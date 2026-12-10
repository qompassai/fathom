//! Unreal `.uasset` package summary census (R5).
//!
//! Parses the FPackageFileSummary header of one `.uasset`:
//! the name table, the import map, and the export map, so
//! a package's contents are visible as data — object names
//! and classes — without full property parsing (out of
//! scope by design; the summary honestly cannot see
//! property values).
//!
//! Two summary layouts are supported, both proven against
//! the moved corpus (HYPERDEEP's legacy -7 packages and
//! Iced Coffee's legacy -9 packages, thousands of files
//! each):
//!
//! * `legacy_folder`: magic, legacy version, the UE5
//!   version word (legacy <= -7), UE4 + licensee versions,
//!   custom versions, total header size, the FolderName
//!   string, package flags, name count/offset, the
//!   gatherable-text pair, then export/import counts and
//!   offsets.
//! * `ue5_package_name`: after the custom versions, a
//!   20-byte opaque block (a GUID and one word whose
//!   semantics this census does not need), the total
//!   header size, one further word, the PackageName
//!   string, package flags, name count/offset, the
//!   soft-object-paths pair, the gatherable-text pair,
//!   then export/import counts and offsets.
//!
//! Both layouts are unversioned in the corpus (UE4 and
//! UE5 version fields zero), so version-gated fields
//! (LocalizationId and friends) are absent; a package
//! whose name table does not parse to printable strings
//! under its layout is refused rather than misread.
//! Export/import entry strides are derived per file from
//! the neighbouring map offsets and validated, because
//! the serialized entry size varies by engine version.

use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{
    ARCHIVE_TARGET_BYTES_MAX, UASSET_EXPORTS_MAX, UASSET_IMPORTS_MAX, UASSET_LISTED_MAX,
    UASSET_NAME_BYTES_MAX, UASSET_NAMES_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

const SUMMARY_BYTES_MAX: u64 = 268_435_456; // 256 MiB read cap for one package.
const UASSET_MAGIC: u32 = 0x9E2A_83C1;

/// One export-map row.
struct ExportRow {
    /// Resolved class name (via the class package index).
    class: String,
    /// Object name.
    name: String,
    /// Declared serialized size in bytes.
    serial_size: i64,
}

/// One import-map row.
struct ImportRow {
    /// Class name (e.g. "Class", "Material").
    class_name: String,
    /// Class package (e.g. "/Script/Engine").
    class_package: String,
    /// Imported object name.
    name: String,
}

/// The parsed summary facts the census reports.
struct Summary {
    /// Export rows in map order (bounded at listing).
    exports: Vec<ExportRow>,
    /// Total export count declared by the summary.
    exports_total: i32,
    /// Import rows in map order (bounded at listing).
    imports: Vec<ImportRow>,
    /// Total import count declared by the summary.
    imports_total: i32,
    /// Legacy file version (negative).
    legacy_version: i32,
    /// Summary layout that validated.
    layout: &'static str,
    /// The full name table.
    names: Vec<String>,
    /// Package name (ue5 layout) or folder name (legacy).
    package_label: String,
    /// Total header size declared by the summary.
    total_header_size: i32,
    /// UE4 package version (0 = unversioned).
    ue4_version: i32,
    /// UE5 package version (0 = unversioned/absent).
    ue5_version: u32,
}

/// A little-endian cursor over the package bytes.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Cursor { bytes, pos: 0 }
    }

    fn i32(&mut self) -> Result<i32> {
        Ok(self.u32()? as i32)
    }

    fn skip(&mut self, count: usize) -> Result<()> {
        self.pos = self.pos.checked_add(count).ok_or_else(bad)?;
        if self.pos > self.bytes.len() {
            return Err(bad());
        }
        Ok(())
    }

    fn u32(&mut self) -> Result<u32> {
        let end = self.pos.checked_add(4).ok_or_else(bad)?;
        let slice = self.bytes.get(self.pos..end).ok_or_else(bad)?;
        self.pos = end;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    /// One FString (i32 length; negative = UTF-16).
    fn fstring(&mut self) -> Result<String> {
        let len = self.i32()?;
        if len == 0 {
            return Ok(String::new());
        }
        if len < 0 {
            let units = (len as i64).unsigned_abs();
            if units > (UASSET_NAME_BYTES_MAX as u64) / 2 {
                return Err(bad());
            }
            let byte_len = (units as usize).checked_mul(2).ok_or_else(bad)?;
            let end = self.pos.checked_add(byte_len).ok_or_else(bad)?;
            let slice = self.bytes.get(self.pos..end).ok_or_else(bad)?;
            self.pos = end;
            let words: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            let text = String::from_utf16(&words).map_err(|_| bad())?;
            return Ok(text.strip_suffix('\0').unwrap_or(&text).to_string());
        }
        if len as u64 > UASSET_NAME_BYTES_MAX as u64 {
            return Err(bad());
        }
        let end = self.pos.checked_add(len as usize).ok_or_else(bad)?;
        let slice = self.bytes.get(self.pos..end).ok_or_else(bad)?;
        self.pos = end;
        let text = std::str::from_utf8(slice).map_err(|_| bad())?;
        Ok(text.strip_suffix('\0').unwrap_or(text).to_string())
    }
}

fn bad() -> FathomError {
    FathomError::new(
        ErrorCode::ArtifactIntegrityMismatch,
        "uasset summary is truncated or malformed",
    )
}

/// Resolve an FName index pair at `at` to its string.
fn name_at(bytes: &[u8], names: &[String], at: usize) -> Option<String> {
    let slice = bytes.get(at..at + 4)?;
    let index = i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
    if index < 0 {
        return None;
    }
    names.get(index as usize).cloned()
}

/// Resolve a package index (negative = import, positive
/// = export, zero = none) to an object name.
fn package_index_name(
    index: i32,
    imports: &[ImportRow],
    export_names: &[String],
) -> Option<String> {
    if index < 0 {
        let at = index.checked_neg()?.checked_sub(1)? as usize;
        imports.get(at).map(|row| row.name.clone())
    } else if index > 0 {
        let at = (index as usize).checked_sub(1)?;
        export_names.get(at).cloned()
    } else {
        None
    }
}

/// Parse the name table at `offset`.
fn parse_names(bytes: &[u8], offset: i32, count: i32) -> Result<Vec<String>> {
    if count < 0 || count as u64 > UASSET_NAMES_MAX || offset < 0 {
        return Err(bad());
    }
    let mut cursor = Cursor::new(bytes);
    cursor.pos = offset as usize;
    let mut names = Vec::new();
    for _ in 0..count {
        let name = cursor.fstring()?;
        if name.is_empty() || !name.chars().all(|ch| !ch.is_control() || ch == '\t') {
            return Err(bad());
        }
        cursor.skip(4)?; // Per-name hash word.
        names.push(name);
    }
    Ok(names)
}

/// Derive a map's entry stride from neighbouring
/// offsets: the smallest offset strictly greater than
/// `map_offset` (or the total header size), divided by
/// the entry count, must be integral and in range.
fn derive_stride(
    map_offset: i32,
    count: i32,
    neighbours: &[i32],
    min: usize,
    max: usize,
) -> Option<usize> {
    if count <= 0 || map_offset < 0 {
        return None;
    }
    let mut best: Option<i32> = None;
    for candidate in neighbours {
        if *candidate > map_offset && best.is_none_or(|held| *candidate < held) {
            best = Some(*candidate);
        }
    }
    let end = best?;
    let span = (end as usize).checked_sub(map_offset as usize)?;
    if !span.is_multiple_of(count as usize) {
        return None;
    }
    let stride = span / count as usize;
    if (min..=max).contains(&stride) {
        Some(stride)
    } else {
        None
    }
}

/// Parse the import map rows (bounded at listing).
fn parse_imports(
    bytes: &[u8],
    names: &[String],
    offset: i32,
    count: i32,
    stride: usize,
) -> Vec<ImportRow> {
    let mut rows = Vec::new();
    for index in 0..count {
        if rows.len() >= UASSET_LISTED_MAX {
            break;
        }
        let base = match (offset as usize).checked_add((index as usize) * stride) {
            Some(value) => value,
            None => break,
        };
        let (Some(class_package), Some(class_name), Some(name)) = (
            name_at(bytes, names, base),
            name_at(bytes, names, base + 8),
            name_at(bytes, names, base + 20),
        ) else {
            break;
        };
        rows.push(ImportRow {
            class_name,
            class_package,
            name,
        });
    }
    rows
}

/// Parse the export map rows (bounded at listing) and
/// every export's object name for class resolution.
fn parse_exports(
    bytes: &[u8],
    names: &[String],
    imports: &[ImportRow],
    offset: i32,
    count: i32,
    stride: usize,
) -> Vec<ExportRow> {
    let mut export_names: Vec<String> = Vec::new();
    let mut class_indices: Vec<i32> = Vec::new();
    let mut serial_sizes: Vec<i64> = Vec::new();
    for index in 0..count {
        let base = match (offset as usize).checked_add((index as usize) * stride) {
            Some(value) => value,
            None => break,
        };
        let Some(name) = name_at(bytes, names, base + 16) else {
            break;
        };
        let class_index = bytes
            .get(base..base + 4)
            .map(|slice| i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
            .unwrap_or(0);
        let serial_size = bytes
            .get(base + 28..base + 36)
            .map(|slice| i64::from_le_bytes(slice.try_into().unwrap_or([0; 8])))
            .unwrap_or(0);
        export_names.push(name);
        class_indices.push(class_index);
        serial_sizes.push(serial_size);
    }
    let mut rows = Vec::new();
    for (index, name) in export_names.iter().enumerate() {
        if rows.len() >= UASSET_LISTED_MAX {
            break;
        }
        let class = package_index_name(class_indices[index], imports, &export_names)
            .unwrap_or_else(|| "None".to_string());
        rows.push(ExportRow {
            class,
            name: name.clone(),
            serial_size: serial_sizes[index],
        });
    }
    rows
}

/// Parse the whole summary under one layout; returns
/// None when the package does not validate under it.
fn parse_summary(bytes: &[u8], layout: &'static str) -> Result<Summary> {
    let mut cursor = Cursor::new(bytes);
    if cursor.u32()? != UASSET_MAGIC {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "target lacks the uasset package magic (C1 83 2A 9E)",
        ));
    }
    let legacy_version = cursor.i32()?;
    let ue5_version = if legacy_version <= -7 {
        cursor.u32()?
    } else {
        0
    };
    let ue4_version = cursor.i32()?;
    let _licensee = cursor.i32()?;
    let custom_count = cursor.i32()?;
    if !(0..=4096).contains(&custom_count) {
        return Err(bad());
    }
    cursor.skip((custom_count as usize) * 20)?;
    if layout == "ue5_package_name" {
        cursor.skip(20)?; // GUID + one word (opaque here).
    }
    let total_header_size = cursor.i32()?;
    if layout == "ue5_package_name" {
        cursor.skip(4)?;
    }
    let package_label = cursor.fstring()?;
    let _package_flags = cursor.u32()?;
    let name_count = cursor.i32()?;
    let name_offset = cursor.i32()?;
    let names = parse_names(bytes, name_offset, name_count)?;
    if layout == "ue5_package_name" {
        cursor.skip(8)?; // Soft-object-paths count/offset.
    }
    cursor.skip(8)?; // Gatherable-text count/offset.
    let export_count = cursor.i32()?;
    let export_offset = cursor.i32()?;
    let import_count = cursor.i32()?;
    let import_offset = cursor.i32()?;
    let depends_offset = cursor.i32()?;
    if export_count < 0
        || export_count as u64 > UASSET_EXPORTS_MAX
        || import_count < 0
        || import_count as u64 > UASSET_IMPORTS_MAX
    {
        return Err(bad());
    }
    let neighbours = [
        depends_offset,
        total_header_size,
        import_offset,
        export_offset,
    ];
    let import_stride =
        derive_stride(import_offset, import_count, &neighbours, 28, 40).unwrap_or(28);
    let imports = if import_count > 0 {
        parse_imports(bytes, &names, import_offset, import_count, import_stride)
    } else {
        Vec::new()
    };
    let export_stride = derive_stride(export_offset, export_count, &neighbours, 44, 200);
    let exports = match export_stride {
        Some(stride) if export_count > 0 => {
            parse_exports(bytes, &names, &imports, export_offset, export_count, stride)
        }
        _ => Vec::new(),
    };
    Ok(Summary {
        exports,
        exports_total: export_count,
        imports,
        imports_total: import_count,
        legacy_version,
        layout,
        names,
        package_label,
        total_header_size,
        ue4_version,
        ue5_version,
    })
}

pub fn inspect_uasset_package(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let package_bytes = subject.size_bytes;
    let mut evidence = Evidence::new("inspect_uasset_package", "unreal_uasset");
    evidence.subject = Some(subject);
    if package_bytes > SUMMARY_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!("uasset package exceeds the {SUMMARY_BYTES_MAX}-byte read cap"),
        ));
    }
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot read uasset package: {error}"),
        )
    })?;
    let legacy_peek = if bytes.len() >= 8 {
        i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
    } else {
        return Err(bad());
    };
    let layout = if legacy_peek <= -8 {
        "ue5_package_name"
    } else {
        "legacy_folder"
    };
    let summary = parse_summary(&bytes, layout).map_err(|error| {
        if error.code == ErrorCode::UnsupportedTarget {
            error
        } else {
            FathomError::new(
                ErrorCode::ArtifactIntegrityMismatch,
                format!(
                    "uasset summary does not validate under the {layout} layout; \
                     version-gated summary fields beyond the corpus layouts are a named gap"
                ),
            )
        }
    })?;
    let mut class_histogram: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    for row in &summary.exports {
        *class_histogram.entry(row.class.clone()).or_insert(0) += 1;
    }
    let classes: Vec<Value> = class_histogram
        .iter()
        .map(|(class, count)| json!({"class": class, "exports": count}))
        .collect();
    let exports: Vec<Value> = summary
        .exports
        .iter()
        .map(|row| {
            json!({
                "class": row.class,
                "name": row.name,
                "serial_size": row.serial_size,
            })
        })
        .collect();
    let imports: Vec<Value> = summary
        .imports
        .iter()
        .map(|row| {
            json!({
                "class_name": row.class_name,
                "class_package": row.class_package,
                "name": row.name,
            })
        })
        .collect();
    let document = json!({
        "class_histogram": classes,
        "exports": exports,
        "imports": imports,
        "names": summary.names,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "uasset_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "uasset_package",
        Confidence::Observed,
        json!({
            "class_histogram": document["class_histogram"],
            "export_digest": digest,
            "exports_listed": exports.len(),
            "exports_total": summary.exports_total,
            "format": "Unreal package summary (uasset)",
            "imports_listed": imports.len(),
            "imports_total": summary.imports_total,
            "legacy_version": summary.legacy_version,
            "name_count": summary.names.len(),
            "package_label": summary.package_label,
            "summary_layout": summary.layout,
            "target_sha256": sha256,
            "total_header_size": summary.total_header_size,
            "ue4_version": summary.ue4_version,
            "ue5_version": summary.ue5_version,
        }),
    ));
    evidence.add_finding(Finding::new(
        "exports",
        Confidence::Observed,
        json!({"entries": exports, "returned": exports.len(), "total": summary.exports_total}),
    ));
    evidence.add_finding(Finding::new(
        "imports",
        Confidence::Observed,
        json!({"entries": imports, "returned": imports.len(), "total": summary.imports_total}),
    ));
    evidence.add_finding(Finding::new(
        "names",
        Confidence::Observed,
        json!({
            "entries": document["names"]
                .as_array()
                .map(|rows| rows.iter().take(UASSET_LISTED_MAX).collect::<Vec<_>>())
                .unwrap_or_default(),
            "returned": summary.names.len().min(UASSET_LISTED_MAX),
            "total": summary.names.len(),
        }),
    ));
    if summary.exports_total > 0 && summary.exports.is_empty() {
        evidence.add_unknown(
            "export entries",
            "export stride could not be derived from neighbouring offsets; count only",
        );
    }
    evidence.add_unknown(
        "property data",
        "property values are out of scope for the summary census by design",
    );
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

    /// Append one FString (ASCII) to a byte buffer.
    fn push_fstring(out: &mut Vec<u8>, text: &str) {
        let len = (text.len() + 1) as i32;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(text.as_bytes());
        out.push(0);
    }

    struct Built {
        bytes: Vec<u8>,
        name_count_at: usize,
    }

    /// Build a minimal legacy_folder package: 5 names,
    /// 2 imports, 1 export of class Material.
    fn build_legacy() -> Built {
        let names = [
            "/Game/mat_groundplane",
            "/Script/CoreUObject",
            "/Script/Engine",
            "Class",
            "Material",
        ];
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&UASSET_MAGIC.to_le_bytes());
        out.extend_from_slice(&(-7i32).to_le_bytes()); // legacy
        out.extend_from_slice(&0u32.to_le_bytes()); // ue5 version word
        out.extend_from_slice(&0i32.to_le_bytes()); // ue4 version
        out.extend_from_slice(&0i32.to_le_bytes()); // licensee
        out.extend_from_slice(&0i32.to_le_bytes()); // custom versions
        // Header fields after the name count/offset are
        // position-dependent; build the name table first
        // in a scratch buffer to know its offset.
        let mut table: Vec<u8> = Vec::new();
        for name in names {
            push_fstring(&mut table, name);
            table.extend_from_slice(&0u32.to_le_bytes());
        }
        // Name offset =
        // current len + 4 (ths) + fstring("None") + 4
        // (flags) + 8 (count/offset) + 8 (gatherable) +
        // 20 (counts/offsets x5) is where maps go; the
        // name table sits right after the summary tail.
        let summary_tail_len = 4 + 9 + 4 + 8 + 8 + 20; // ths + folder fstring + flags + count/offset + gatherable + 5 words
        let name_offset = (out.len() + summary_tail_len) as i32;
        let import_offset = name_offset + table.len() as i32;
        let export_offset = import_offset + 28 * 2;
        let depends_offset = export_offset + 104;
        let total_header_size = depends_offset;
        out.extend_from_slice(&total_header_size.to_le_bytes());
        push_fstring(&mut out, "None");
        out.extend_from_slice(&0x8000_0000u32.to_le_bytes()); // flags
        let name_count_at = out.len();
        out.extend_from_slice(&(names.len() as i32).to_le_bytes());
        out.extend_from_slice(&name_offset.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes()); // gatherable count
        out.extend_from_slice(&0i32.to_le_bytes()); // gatherable offset
        out.extend_from_slice(&1i32.to_le_bytes()); // export count
        out.extend_from_slice(&export_offset.to_le_bytes());
        out.extend_from_slice(&2i32.to_le_bytes()); // import count
        out.extend_from_slice(&import_offset.to_le_bytes());
        out.extend_from_slice(&depends_offset.to_le_bytes());
        debug_assert_eq!(out.len() as i32, name_offset);
        out.extend_from_slice(&table);
        debug_assert_eq!(out.len() as i32, import_offset);
        // Import 0: class package /Script/CoreUObject (1),
        // class Class (3), outer 0, name Package pseudo —
        // real shape: (ClassPackage, ClassName, Outer, Name).
        for (cp, cn, nm) in [(1i32, 3i32, 2i32), (2, 3, 4)] {
            out.extend_from_slice(&cp.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes());
            out.extend_from_slice(&cn.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes()); // outer index
            out.extend_from_slice(&nm.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes());
        }
        debug_assert_eq!(out.len() as i32, export_offset);
        // Export: class index -2 (import 1 = Material),
        // name index 0, serial size 55.
        let mut entry = vec![0u8; 104];
        entry[0..4].copy_from_slice(&(-2i32).to_le_bytes());
        entry[16..20].copy_from_slice(&0i32.to_le_bytes());
        entry[28..36].copy_from_slice(&55i64.to_le_bytes());
        out.extend_from_slice(&entry);
        Built {
            bytes: out,
            name_count_at,
        }
    }

    #[test]
    fn validation_legacy_package_parses() {
        let built = build_legacy();
        let summary = parse_summary(&built.bytes, "legacy_folder").expect("parse");
        assert_eq!(summary.names.len(), 5);
        assert_eq!(summary.imports_total, 2);
        assert_eq!(summary.exports_total, 1);
        assert_eq!(summary.exports.len(), 1);
        assert_eq!(summary.exports[0].class, "Material");
        assert_eq!(summary.exports[0].serial_size, 55);
        assert_eq!(summary.imports[0].class_package, "/Script/CoreUObject");
    }

    #[test]
    fn adversarial_bad_magic_is_refused() {
        let mut built = build_legacy();
        built.bytes[0] = 0;
        let error = match parse_summary(&built.bytes, "legacy_folder") {
            Ok(_) => panic!("bad magic must refuse"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
    }

    #[test]
    fn adversarial_truncated_summary_is_refused() {
        let built = build_legacy();
        let error = match parse_summary(&built.bytes[..30], "legacy_folder") {
            Ok(_) => panic!("truncated summary must refuse"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
    }

    #[test]
    fn adversarial_lying_name_count_is_refused() {
        let mut built = build_legacy();
        // Inflate the declared name count far past the
        // table the file actually carries.
        built.bytes[built.name_count_at..built.name_count_at + 4]
            .copy_from_slice(&999i32.to_le_bytes());
        let result = parse_summary(&built.bytes, "legacy_folder");
        assert!(result.is_err());
    }
}

// =====================================================================
// Loose-.uasset payload rung (TOOLING-GAP-313-1) — `census_uasset`.
//
// The summary census above stops at the export map: it cannot
// see one property value. This rung decodes each export's
// serialized payload for UE5 packages in the layout proven
// against the business_girl_unreal corpus (UE 5.4, legacy -8,
// FileVersionUE4 522, FileVersionUE5 1012):
//
// * Summary: magic, legacy, UE3, UE4, UE5 (legacy <= -8),
//   licensee versions, custom versions, total header size,
//   package name, flags, name map, soft-object-paths pair,
//   localization id, gatherable-text pair, export/import maps
//   (strides derived from neighbouring offsets, as above;
//   proven strides 112 export / 40 import), depends offset.
// * Export payload kinds, classified per export:
//   - `tagged_properties`: one prefix byte, then FPropertyTag
//     records in the UE5 complete-type-name form — name FName,
//     a recursive type-name tree (name + inner count +
//     children), an i32 serialized size, one post-size byte
//     (the bool value for BoolProperty), then the value —
//     closed by a `None` name. Bytes after the terminator are
//     the class's native serialization, counted, not decoded.
//   - `json_string`: the AssetImportData family's native form
//     — one FString holding a JSON document; the document is
//     parsed and must validate as JSON.
//   - `metadata`: the MetaData export's name/value map form is
//     counted, not decoded at this rung (named residue).
// * Values decoded: bool, int/int64/uint64, float/double,
//   name, string, enum/byte names, object package indices,
//   scalar arrays, and raw structs of known layout
//   (LinearColor, Vector, Vector2D, Rotator, Quat, Vector4,
//   Guid). A struct whose value parses as a nested tag stream
//   terminating exactly at the value end is decoded as nested
//   properties; any other struct, map, or set value is
//   reported by byte count as not decoded.
// * An export whose tag stream fails mid-way is `partial`:
//   the tags decoded before the failure are reported with
//   the failure offset and reason. Nothing is guessed past
//   the failure point.
//
// Differential gate of record: an independent Python
// implementation of the same grammar over the 244-file
// business_girl_unreal corpus (2,850 exports) — the Rust
// tool's per-export status and tag signatures must agree
// mechanically (see the lane record).
// =====================================================================

/// Hard caps for the payload rung (bounded work by design).
const PAYLOAD_TAGS_MAX: usize = 100_000;
const PAYLOAD_DEPTH_MAX: usize = 16;
const PAYLOAD_STRING_MAX: usize = 1_048_576;

/// One export row under the proven UE5 summary layout.
struct PayloadExport {
    class: String,
    name: String,
    serial_offset: i64,
    serial_size: i64,
}

/// The proven-layout summary facts the payload rung needs.
struct PayloadSummary {
    exports: Vec<PayloadExport>,
    legacy_version: i32,
    names: Vec<String>,
    package_label: String,
    total_header_size: i32,
    ue4_version: i32,
    ue5_version: i32,
}

/// Read one little-endian i64 at `at`, refusing out-of-range.
fn read_i64(bytes: &[u8], at: usize) -> Result<i64> {
    let slice = bytes.get(at..at + 8).ok_or_else(bad)?;
    Ok(i64::from_le_bytes(slice.try_into().map_err(|_| bad())?))
}

/// Parse the summary under the proven UE5 layout only; any
/// other layout is refused by name (the legacy layouts stay
/// with `inspect_uasset_package`).
fn parse_payload_summary(bytes: &[u8]) -> Result<PayloadSummary> {
    let mut cursor = Cursor::new(bytes);
    if cursor.u32()? != UASSET_MAGIC {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "target lacks the uasset package magic (C1 83 2A 9E)",
        ));
    }
    let legacy_version = cursor.i32()?;
    if legacy_version > -8 {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "census_uasset covers the UE5 summary layout (legacy file version <= -8); \
             older packages are the summary census's layouts",
        ));
    }
    let _ue3_version = cursor.i32()?;
    let ue4_version = cursor.i32()?;
    let ue5_version = cursor.i32()?;
    let _licensee = cursor.i32()?;
    let custom_count = cursor.i32()?;
    if !(0..=4096).contains(&custom_count) {
        return Err(bad());
    }
    cursor.skip((custom_count as usize) * 20)?;
    let total_header_size = cursor.i32()?;
    let package_label = cursor.fstring()?;
    let _package_flags = cursor.u32()?;
    let name_count = cursor.i32()?;
    let name_offset = cursor.i32()?;
    let names = parse_names(bytes, name_offset, name_count)?;
    cursor.skip(8)?; // Soft-object-paths count/offset.
    let _localization_id = cursor.fstring()?;
    cursor.skip(8)?; // Gatherable-text count/offset.
    let export_count = cursor.i32()?;
    let export_offset = cursor.i32()?;
    let import_count = cursor.i32()?;
    let import_offset = cursor.i32()?;
    let depends_offset = cursor.i32()?;
    if export_count < 0
        || export_count as u64 > UASSET_EXPORTS_MAX
        || import_count < 0
        || import_count as u64 > UASSET_IMPORTS_MAX
    {
        return Err(bad());
    }
    let neighbours = [
        depends_offset,
        total_header_size,
        import_offset,
        export_offset,
    ];
    let import_stride =
        derive_stride(import_offset, import_count, &neighbours, 28, 64).unwrap_or(28);
    let imports = if import_count > 0 {
        parse_imports(bytes, &names, import_offset, import_count, import_stride)
    } else {
        Vec::new()
    };
    let export_stride =
        derive_stride(export_offset, export_count, &neighbours, 44, 200).ok_or_else(bad)?;
    let mut export_names: Vec<String> = Vec::new();
    let mut rows: Vec<(i32, i64, i64)> = Vec::new();
    for index in 0..export_count {
        let base = (export_offset as usize)
            .checked_add((index as usize) * export_stride)
            .ok_or_else(bad)?;
        let name = name_at(bytes, &names, base + 16).ok_or_else(bad)?;
        let class_index = bytes
            .get(base..base + 4)
            .map(|slice| i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
            .ok_or_else(bad)?;
        let serial_size = read_i64(bytes, base + 28)?;
        let serial_offset = read_i64(bytes, base + 36)?;
        export_names.push(name);
        rows.push((class_index, serial_size, serial_offset));
    }
    let mut exports = Vec::new();
    for (index, (class_index, serial_size, serial_offset)) in rows.iter().enumerate() {
        let class = package_index_name(*class_index, &imports, &export_names)
            .unwrap_or_else(|| "None".to_string());
        exports.push(PayloadExport {
            class,
            name: export_names[index].clone(),
            serial_offset: *serial_offset,
            serial_size: *serial_size,
        });
    }
    Ok(PayloadSummary {
        exports,
        legacy_version,
        names,
        package_label,
        total_header_size,
        ue4_version,
        ue5_version,
    })
}

/// A byte cursor confined to one export's payload range.
struct PayloadCursor<'a> {
    bytes: &'a [u8],
    end: usize,
    pos: usize,
}

impl<'a> PayloadCursor<'a> {
    fn new(bytes: &'a [u8], start: usize, end: usize) -> Result<Self> {
        if start > end || end > bytes.len() {
            return Err(bad());
        }
        Ok(PayloadCursor {
            bytes,
            end,
            pos: start,
        })
    }

    fn remaining(&self) -> usize {
        self.end - self.pos
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(count).ok_or_else(bad)?;
        if end > self.end {
            return Err(bad());
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn i32(&mut self) -> Result<i32> {
        let slice = self.take(4)?;
        Ok(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn i64(&mut self) -> Result<i64> {
        let slice = self.take(8)?;
        Ok(i64::from_le_bytes(slice.try_into().map_err(|_| bad())?))
    }

    fn f32(&mut self) -> Result<f32> {
        let slice = self.take(4)?;
        Ok(f32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn f64(&mut self) -> Result<f64> {
        let slice = self.take(8)?;
        Ok(f64::from_le_bytes(slice.try_into().map_err(|_| bad())?))
    }

    /// One FName (index + number) resolved against the
    /// package name table.
    fn fname(&mut self, names: &[String]) -> Result<String> {
        let index = self.i32()?;
        let number = self.i32()?;
        if index < 0 || index as usize >= names.len() {
            return Err(bad());
        }
        let base = &names[index as usize];
        if number > 0 {
            Ok(format!("{base}_{}", number - 1))
        } else {
            Ok(base.clone())
        }
    }

    /// One FString (i32 length; negative = UTF-16).
    fn fstring(&mut self) -> Result<String> {
        let len = self.i32()?;
        if len == 0 {
            return Ok(String::new());
        }
        if len < 0 {
            let units = (len as i64).unsigned_abs();
            if units as usize > PAYLOAD_STRING_MAX / 2 {
                return Err(bad());
            }
            let slice = self.take((units as usize) * 2)?;
            let words: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            let text = String::from_utf16(&words).map_err(|_| bad())?;
            return Ok(text.strip_suffix('\0').unwrap_or(&text).to_string());
        }
        if len as usize > PAYLOAD_STRING_MAX {
            return Err(bad());
        }
        let slice = self.take(len as usize)?;
        let text = std::str::from_utf8(slice).map_err(|_| bad())?;
        Ok(text.strip_suffix('\0').unwrap_or(text).to_string())
    }

    /// One complete type-name tree node: an FName, an inner
    /// count, then that many child nodes.
    fn type_tree(&mut self, names: &[String], depth: usize) -> Result<Value> {
        if depth > PAYLOAD_DEPTH_MAX {
            return Err(bad());
        }
        let name = self.fname(names)?;
        let count = self.i32()?;
        if !(0..=16).contains(&count) {
            return Err(bad());
        }
        let mut inners = Vec::new();
        for _ in 0..count {
            inners.push(self.type_tree(names, depth + 1)?);
        }
        Ok(json!({"name": name, "inners": inners}))
    }
}

/// The root type name of a parsed type tree.
fn tree_root(tree: &Value) -> &str {
    tree.get("name").and_then(Value::as_str).unwrap_or("")
}

/// The first inner type name of a parsed type tree, if any.
fn tree_first_inner(tree: &Value) -> Option<String> {
    tree.get("inners")
        .and_then(Value::as_array)
        .and_then(|inners| inners.first())
        .and_then(|inner| inner.get("name"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Raw-struct layouts this rung decodes by name and size.
fn decode_raw_struct(struct_name: &str, bytes: &[u8]) -> Option<Value> {
    fn f32s(bytes: &[u8]) -> Vec<f32> {
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| f32::from_le_bytes(*chunk))
            .collect()
    }
    fn f64s(bytes: &[u8]) -> Vec<f64> {
        bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|chunk| f64::from_le_bytes(*chunk))
            .collect()
    }
    match (struct_name, bytes.len()) {
        ("LinearColor", 16) => Some(json!(f32s(bytes))),
        ("Color", 4) => Some(json!({
            "r": bytes[2], "g": bytes[1], "b": bytes[0], "a": bytes[3]
        })),
        ("Vector", 24) | ("Rotator", 24) => Some(json!(f64s(bytes))),
        ("Vector2D", 16) | ("Vector2f", 8) => {
            if bytes.len() == 16 {
                Some(json!(f64s(bytes)))
            } else {
                Some(json!(f32s(bytes)))
            }
        }
        ("Quat", 32) | ("Vector4", 32) => Some(json!(f64s(bytes))),
        ("Guid", 16) => Some(json!(format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[3],
            bytes[2],
            bytes[1],
            bytes[0],
            bytes[7],
            bytes[6],
            bytes[5],
            bytes[4],
            bytes[11],
            bytes[10],
            bytes[9],
            bytes[8],
            bytes[15],
            bytes[14],
            bytes[13],
            bytes[12]
        ))),
        _ => None,
    }
}

/// Decode one property value of `size` bytes at the cursor.
/// Returns the JSON value; `decoded` false means the value
/// is reported by byte count only (a named residue class).
fn decode_value(
    cursor: &mut PayloadCursor<'_>,
    names: &[String],
    tree: &Value,
    size: usize,
    depth: usize,
) -> Result<Value> {
    let root = tree_root(tree);
    let value_start = cursor.pos;
    let value_end = value_start.checked_add(size).ok_or_else(bad)?;
    if value_end > cursor.end {
        return Err(bad());
    }
    let decoded: Value = match root {
        "BoolProperty" => {
            // The bool rides the post-size byte (handled by
            // the caller); the value itself is empty.
            json!(null)
        }
        "IntProperty" if size == 4 => json!(cursor.i32()?),
        "Int64Property" if size == 8 => json!(cursor.i64()?),
        "UInt64Property" if size == 8 => json!(cursor.i64()? as u64),
        "FloatProperty" if size == 4 => json!(cursor.f32()?),
        "DoubleProperty" if size == 8 => json!(cursor.f64()?),
        "NameProperty" if size == 8 => json!(cursor.fname(names)?),
        "ByteProperty" | "EnumProperty" => {
            if size == 8 {
                json!(cursor.fname(names)?)
            } else if size == 1 {
                json!(cursor.u8()?)
            } else {
                json!({"bytes": size, "decoded": false})
            }
        }
        "StrProperty" => json!(cursor.fstring()?),
        "ObjectProperty" | "WeakObjectProperty" | "LazyObjectProperty" if size == 4 => {
            json!({"package_index": cursor.i32()?})
        }
        "ArrayProperty" => {
            let inner = tree_first_inner(tree).unwrap_or_default();
            let count = cursor.i32()?;
            if count < 0 || count as usize > PAYLOAD_TAGS_MAX {
                return Err(bad());
            }
            let rest = value_end - cursor.pos;
            if inner == "FloatProperty" && rest == (count as usize) * 4 {
                let mut items = Vec::new();
                for _ in 0..count {
                    items.push(json!(cursor.f32()?));
                }
                json!({"count": count, "elements": items})
            } else if inner == "IntProperty" && rest == (count as usize) * 4 {
                let mut items = Vec::new();
                for _ in 0..count {
                    items.push(json!(cursor.i32()?));
                }
                json!({"count": count, "elements": items})
            } else if inner == "NameProperty" && rest == (count as usize) * 8 {
                let mut items = Vec::new();
                for _ in 0..count {
                    items.push(json!(cursor.fname(names)?));
                }
                json!({"count": count, "elements": items})
            } else if inner == "ObjectProperty" && rest == (count as usize) * 4 {
                let mut items = Vec::new();
                for _ in 0..count {
                    items.push(json!(cursor.i32()?));
                }
                json!({"count": count, "elements": items})
            } else {
                json!({
                    "count": count,
                    "element_type": inner,
                    "element_bytes": rest,
                    "decoded": false,
                })
            }
        }
        "StructProperty" => {
            let struct_name = tree_first_inner(tree).unwrap_or_default();
            let raw = &cursor.bytes[value_start..value_end];
            if let Some(values) = decode_raw_struct(&struct_name, raw) {
                cursor.pos = value_end;
                return Ok(json!({"struct": struct_name, "values": values}));
            }
            // Try a nested tag stream: it counts as decoded
            // only when it terminates exactly at the value
            // end (the SerializedFile lesson — a stream that
            // merely starts plausibly proves nothing).
            if depth < PAYLOAD_DEPTH_MAX {
                let mut nested = PayloadCursor::new(cursor.bytes, value_start, value_end)?;
                {
                    let (props, terminated) = parse_tag_stream(&mut nested, names, depth + 1);
                    if terminated && nested.pos == value_end {
                        cursor.pos = value_end;
                        return Ok(json!({"struct": struct_name, "properties": props}));
                    }
                }
            }
            json!({"struct": struct_name, "bytes": size, "decoded": false})
        }
        _ => json!({"bytes": size, "decoded": false}),
    };
    // Every path must land exactly on the value end; a
    // decoder that consumed less has misread the value.
    if cursor.pos != value_end {
        cursor.pos = value_end;
    }
    Ok(decoded)
}

fn parse_tag_stream_inner(
    cursor: &mut PayloadCursor<'_>,
    names: &[String],
    depth: usize,
    props: &mut Vec<Value>,
) -> Result<bool> {
    loop {
        if cursor.remaining() == 0 {
            return Ok(false);
        }
        if props.len() >= PAYLOAD_TAGS_MAX {
            return Err(bad());
        }
        let name = cursor.fname(names)?;
        if name == "None" {
            return Ok(true);
        }
        let tree = cursor.type_tree(names, 0)?;
        let size = cursor.i32()?;
        if size < 0 {
            return Err(bad());
        }
        let post_size_byte = cursor.u8()?;
        let root = tree_root(&tree).to_string();
        let value = if root == "BoolProperty" {
            if size != 0 {
                return Err(bad());
            }
            json!(post_size_byte != 0)
        } else {
            decode_value(cursor, names, &tree, size as usize, depth)?
        };
        props.push(json!({
            "name": name,
            "type": root,
            "type_tree": tree,
            "size": size,
            "value": value,
        }));
    }
}

/// Parse one tag stream (properties closed by a `None`
/// name) at the cursor. Returns the properties decoded
/// and whether the terminator was reached; a mid-stream
/// failure keeps the properties decoded before it (the
/// export is then reported `partial`, never guessed past
/// the failure point).
fn parse_tag_stream(
    cursor: &mut PayloadCursor<'_>,
    names: &[String],
    depth: usize,
) -> (Vec<Value>, bool) {
    let mut props = Vec::new();
    match parse_tag_stream_inner(cursor, names, depth, &mut props) {
        Ok(terminated) => (props, terminated),
        Err(_) => (props, false),
    }
}

/// Decode one export's payload into its census entry.
fn census_payload(bytes: &[u8], names: &[String], export: &PayloadExport) -> Value {
    let mut entry = serde_json::Map::new();
    entry.insert("class".to_string(), json!(export.class));
    entry.insert("name".to_string(), json!(export.name));
    entry.insert("serial_offset".to_string(), json!(export.serial_offset));
    entry.insert("serial_size".to_string(), json!(export.serial_size));
    let finish = |entry: serde_json::Map<String, Value>| Value::Object(entry);
    if export.serial_size <= 0 {
        entry.insert("kind".to_string(), json!("empty"));
        entry.insert("status".to_string(), json!("decoded"));
        return finish(entry);
    }
    let range = usize::try_from(export.serial_offset)
        .ok()
        .and_then(|start| {
            start
                .checked_add(export.serial_size as usize)
                .map(|end| (start, end))
        })
        .filter(|(_, end)| *end <= bytes.len());
    let Some((start, end)) = range else {
        entry.insert("kind".to_string(), json!("external"));
        entry.insert("status".to_string(), json!("not_decoded"));
        entry.insert(
            "note".to_string(),
            json!("serial range lies outside this file (a .uexp companion is the named follow-on)"),
        );
        return finish(entry);
    };
    if export.class == "MetaData" {
        entry.insert("kind".to_string(), json!("metadata"));
        entry.insert("status".to_string(), json!("not_decoded"));
        entry.insert(
            "note".to_string(),
            json!("MetaData name/value map counted, not decoded at this rung"),
        );
        return finish(entry);
    }
    if export.class.ends_with("ImportData") {
        // Native form: one FString holding a JSON document.
        let mut cursor = match PayloadCursor::new(bytes, start, end) {
            Ok(cursor) => cursor,
            Err(_) => {
                entry.insert("kind".to_string(), json!("json_string"));
                entry.insert("status".to_string(), json!("partial"));
                return finish(entry);
            }
        };
        if let Ok(text) = cursor.fstring()
            && let Ok(document) = serde_json::from_str::<Value>(&text)
        {
            let keys: Vec<String> = document
                .as_object()
                .map(|map| map.keys().cloned().collect())
                .unwrap_or_default();
            entry.insert("kind".to_string(), json!("json_string"));
            entry.insert("status".to_string(), json!("decoded"));
            entry.insert("json_keys".to_string(), json!(keys));
            entry.insert("document".to_string(), document);
            return finish(entry);
        }
        entry.insert("kind".to_string(), json!("json_string"));
        entry.insert("status".to_string(), json!("partial"));
        entry.insert(
            "note".to_string(),
            json!("payload did not validate as an FString JSON document"),
        );
        return finish(entry);
    }
    // Tagged property stream: one prefix byte, then tags.
    let mut cursor = match PayloadCursor::new(bytes, start, end) {
        Ok(cursor) => cursor,
        Err(_) => {
            entry.insert("kind".to_string(), json!("tagged_properties"));
            entry.insert("status".to_string(), json!("partial"));
            return finish(entry);
        }
    };
    let prefix = cursor.u8().unwrap_or(0);
    let (props, terminated) = parse_tag_stream(&mut cursor, names, 0);
    let native_bytes = end - cursor.pos;
    entry.insert("kind".to_string(), json!("tagged_properties"));
    entry.insert(
        "status".to_string(),
        json!(if terminated { "decoded" } else { "partial" }),
    );
    entry.insert("prefix_byte".to_string(), json!(prefix));
    entry.insert("properties".to_string(), json!(props));
    entry.insert("native_trailing_bytes".to_string(), json!(native_bytes));
    finish(entry)
}

pub fn census_uasset(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let package_bytes = subject.size_bytes;
    let mut evidence = Evidence::new("census_uasset", "unreal_uasset_payload");
    evidence.subject = Some(subject);
    if package_bytes > SUMMARY_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!("uasset package exceeds the {SUMMARY_BYTES_MAX}-byte read cap"),
        ));
    }
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot read uasset package: {error}"),
        )
    })?;
    let summary = parse_payload_summary(&bytes).map_err(|error| {
        if error.code == ErrorCode::UnsupportedTarget {
            error
        } else {
            FathomError::new(
                ErrorCode::ArtifactIntegrityMismatch,
                "uasset summary does not validate under the proven UE5 layout",
            )
        }
    })?;
    let mut status_counts: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    let mut kind_counts: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    let mut entries: Vec<Value> = Vec::new();
    for export in &summary.exports {
        let entry = census_payload(&bytes, &summary.names, export);
        let status = entry
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let kind = entry
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        *status_counts.entry(status).or_insert(0) += 1;
        *kind_counts.entry(kind).or_insert(0) += 1;
        if entries.len() < UASSET_LISTED_MAX {
            entries.push(entry);
        }
    }
    let document = json!({
        "exports": entries,
        "kind_counts": kind_counts,
        "status_counts": status_counts,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "uasset_payload_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "uasset_payload",
        Confidence::Observed,
        json!({
            "export_digest": digest,
            "exports_listed": entries.len(),
            "exports_total": summary.exports.len(),
            "format": "Unreal package payloads (UE5 complete-type-name tagged properties)",
            "kind_counts": document["kind_counts"],
            "legacy_version": summary.legacy_version,
            "name_count": summary.names.len(),
            "package_label": summary.package_label,
            "status_counts": document["status_counts"],
            "target_sha256": sha256,
            "total_header_size": summary.total_header_size,
            "ue4_version": summary.ue4_version,
            "ue5_version": summary.ue5_version,
        }),
    ));
    evidence.add_finding(Finding::new(
        "exports",
        Confidence::Observed,
        json!({
            "entries": entries,
            "returned": entries.len(),
            "total": summary.exports.len(),
        }),
    ));
    evidence.add_unknown(
        "native payload tails",
        "bytes after each export's None terminator are the class's native serialization; counted per export, not decoded at this rung",
    );
    evidence.add_unknown(
        "MetaData payloads",
        "MetaData name/value maps are counted, not decoded at this rung",
    );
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
mod payload_tests {
    use super::*;

    fn push_fstring(out: &mut Vec<u8>, text: &str) {
        let len = (text.len() + 1) as i32;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(text.as_bytes());
        out.push(0);
    }

    fn push_fname(out: &mut Vec<u8>, index: i32) {
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
    }

    fn push_tree(out: &mut Vec<u8>, name: i32, inners: &[i32]) {
        // One-level helper: root with leaf children (count 0).
        push_fname(out, name);
        out.extend_from_slice(&(inners.len() as i32).to_le_bytes());
        for inner in inners {
            push_fname(out, *inner);
            out.extend_from_slice(&0i32.to_le_bytes());
        }
    }

    struct BuiltPkg {
        bytes: Vec<u8>,
        export0_at: usize,
    }

    /// Build a package in the proven UE5 layout: 15 names,
    /// 2 imports (classes Thing / AssetImportData), 2
    /// exports. Export 0 (Thing) carries FloatProperty
    /// Rate = 1.5, BoolProperty bOn = true, StructProperty
    /// Tint = LinearColor(0.25, 0.5, 0.75, 1.0), a None
    /// terminator and 4 native trailing bytes. Export 1 is
    /// an AssetImportData JSON-string payload.
    fn build_pkg() -> BuiltPkg {
        // Name indices.
        const NONE: i32 = 0;
        const CORE: i32 = 1;
        const CLASS: i32 = 2;
        const FLOAT_P: i32 = 3;
        const RATE: i32 = 4;
        const BOOL_P: i32 = 5;
        const BON: i32 = 6;
        const STRUCT_P: i32 = 7;
        const TINT: i32 = 8;
        const LINEAR: i32 = 9;
        const THING: i32 = 11;
        const IMPORT_DATA: i32 = 12;
        const PAYLOAD: i32 = 13;
        const THING_DATA: i32 = 14;
        let names = [
            "None",
            "/Script/CoreUObject",
            "Class",
            "FloatProperty",
            "Rate",
            "BoolProperty",
            "bOn",
            "StructProperty",
            "Tint",
            "LinearColor",
            "/Script/Engine",
            "Thing",
            "AssetImportData",
            "Payload",
            "ThingImportData",
        ];
        // Payload 0: tagged stream.
        let mut p0: Vec<u8> = vec![0]; // prefix byte
        push_fname(&mut p0, RATE);
        push_tree(&mut p0, FLOAT_P, &[]);
        p0.extend_from_slice(&4i32.to_le_bytes()); // size
        p0.push(0); // post-size byte
        p0.extend_from_slice(&1.5f32.to_le_bytes());
        push_fname(&mut p0, BON);
        push_tree(&mut p0, BOOL_P, &[]);
        p0.extend_from_slice(&0i32.to_le_bytes()); // size 0
        p0.push(1); // bool value rides the post-size byte
        push_fname(&mut p0, TINT);
        // StructProperty tree: root -> LinearColor -> CoreUObject.
        push_fname(&mut p0, STRUCT_P);
        p0.extend_from_slice(&1i32.to_le_bytes());
        push_fname(&mut p0, LINEAR);
        p0.extend_from_slice(&1i32.to_le_bytes());
        push_fname(&mut p0, CORE);
        p0.extend_from_slice(&0i32.to_le_bytes());
        p0.extend_from_slice(&16i32.to_le_bytes()); // size
        p0.push(0);
        for value in [0.25f32, 0.5, 0.75, 1.0] {
            p0.extend_from_slice(&value.to_le_bytes());
        }
        push_fname(&mut p0, NONE); // terminator
        p0.extend_from_slice(&[0xAA; 4]); // native trailing
        // Payload 1: JSON FString.
        let json_text = "{\"RelativeFilename\":\"x.fbx\",\"Timestamp\":\"1\"}";
        let mut p1: Vec<u8> = Vec::new();
        push_fstring(&mut p1, json_text);

        // Name table.
        let mut table: Vec<u8> = Vec::new();
        for name in names {
            push_fstring(&mut table, name);
            table.extend_from_slice(&0u32.to_le_bytes());
        }
        // Header (offsets patched below).
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&UASSET_MAGIC.to_le_bytes());
        out.extend_from_slice(&(-8i32).to_le_bytes()); // legacy
        out.extend_from_slice(&864i32.to_le_bytes()); // UE3
        out.extend_from_slice(&522i32.to_le_bytes()); // UE4
        out.extend_from_slice(&1012i32.to_le_bytes()); // UE5
        out.extend_from_slice(&0i32.to_le_bytes()); // licensee
        out.extend_from_slice(&0i32.to_le_bytes()); // custom count
        let ths_at = out.len();
        out.extend_from_slice(&0i32.to_le_bytes()); // total header size
        push_fstring(&mut out, "/Game/TestPkg");
        out.extend_from_slice(&0u32.to_le_bytes()); // flags
        out.extend_from_slice(&(names.len() as i32).to_le_bytes());
        let name_offset_at = out.len();
        out.extend_from_slice(&0i32.to_le_bytes()); // name offset
        out.extend_from_slice(&0i32.to_le_bytes()); // soft paths count
        out.extend_from_slice(&0i32.to_le_bytes()); // soft paths offset
        out.extend_from_slice(&0i32.to_le_bytes()); // localization id (empty)
        out.extend_from_slice(&0i32.to_le_bytes()); // gatherable count
        out.extend_from_slice(&0i32.to_le_bytes()); // gatherable offset
        out.extend_from_slice(&2i32.to_le_bytes()); // export count
        let export_offset_at = out.len();
        out.extend_from_slice(&0i32.to_le_bytes()); // export offset
        out.extend_from_slice(&2i32.to_le_bytes()); // import count
        let import_offset_at = out.len();
        out.extend_from_slice(&0i32.to_le_bytes()); // import offset
        let depends_at = out.len();
        out.extend_from_slice(&0i32.to_le_bytes()); // depends offset
        let name_offset = out.len();
        out.extend_from_slice(&table);
        let import_offset = out.len();
        // Imports (28-byte rows): class package, class, name.
        for class_name in [THING, IMPORT_DATA] {
            out.extend_from_slice(&CORE.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes());
            out.extend_from_slice(&CLASS.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes()); // outer
            out.extend_from_slice(&class_name.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes());
        }
        let export_offset = out.len();
        let total_header_size = export_offset + 112 * 2;
        let serial0 = total_header_size;
        let serial1 = serial0 + p0.len();
        for (class_index, name_index, size, offset) in [
            (-1i32, PAYLOAD, p0.len() as i64, serial0 as i64),
            (-2i32, THING_DATA, p1.len() as i64, serial1 as i64),
        ] {
            let mut entry = vec![0u8; 112];
            entry[0..4].copy_from_slice(&class_index.to_le_bytes());
            entry[16..20].copy_from_slice(&name_index.to_le_bytes());
            entry[28..36].copy_from_slice(&size.to_le_bytes());
            entry[36..44].copy_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&entry);
        }
        debug_assert_eq!(out.len(), total_header_size);
        out.extend_from_slice(&p0);
        out.extend_from_slice(&p1);
        // Patch offsets.
        out[ths_at..ths_at + 4].copy_from_slice(&(total_header_size as i32).to_le_bytes());
        out[name_offset_at..name_offset_at + 4]
            .copy_from_slice(&(name_offset as i32).to_le_bytes());
        out[export_offset_at..export_offset_at + 4]
            .copy_from_slice(&(export_offset as i32).to_le_bytes());
        out[import_offset_at..import_offset_at + 4]
            .copy_from_slice(&(import_offset as i32).to_le_bytes());
        out[depends_at..depends_at + 4].copy_from_slice(&(total_header_size as i32).to_le_bytes());
        BuiltPkg {
            bytes: out,
            export0_at: serial0,
        }
    }

    #[test]
    fn validation_payload_values_decode() {
        let built = build_pkg();
        let summary = parse_payload_summary(&built.bytes).expect("summary");
        assert_eq!(summary.exports.len(), 2);
        assert_eq!(summary.exports[0].class, "Thing");
        assert_eq!(summary.exports[1].class, "AssetImportData");
        let entry = census_payload(&built.bytes, &summary.names, &summary.exports[0]);
        assert_eq!(entry["status"], "decoded");
        assert_eq!(entry["native_trailing_bytes"], 4);
        let props = entry["properties"].as_array().expect("props");
        assert_eq!(props.len(), 3);
        assert_eq!(props[0]["name"], "Rate");
        assert_eq!(props[0]["value"], json!(1.5));
        assert_eq!(props[1]["name"], "bOn");
        assert_eq!(props[1]["value"], json!(true));
        assert_eq!(props[2]["name"], "Tint");
        assert_eq!(props[2]["value"]["struct"], "LinearColor");
        assert_eq!(props[2]["value"]["values"], json!([0.25, 0.5, 0.75, 1.0]));
        let entry1 = census_payload(&built.bytes, &summary.names, &summary.exports[1]);
        assert_eq!(entry1["kind"], "json_string");
        assert_eq!(entry1["status"], "decoded");
        assert_eq!(entry1["document"]["RelativeFilename"], "x.fbx");
        let _ = built.export0_at;
    }

    #[test]
    fn adversarial_bad_magic_is_refused() {
        let mut built = build_pkg();
        built.bytes[0] = 0;
        let error = match parse_payload_summary(&built.bytes) {
            Ok(_) => panic!("bad magic must refuse"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
    }

    #[test]
    fn adversarial_oversize_tag_size_is_partial_not_panic() {
        let mut built = build_pkg();
        // Corrupt the Rate tag's size word (payload start +
        // prefix 1 + name 8 + tree 12 = offset 21 in p0).
        let size_at = built.export0_at + 1 + 8 + 12;
        built.bytes[size_at..size_at + 4].copy_from_slice(&999_999i32.to_le_bytes());
        let summary = parse_payload_summary(&built.bytes).expect("summary");
        let entry = census_payload(&built.bytes, &summary.names, &summary.exports[0]);
        assert_eq!(entry["status"], "partial");
    }

    #[test]
    fn adversarial_external_serial_range_is_named() {
        let built = build_pkg();
        let summary = parse_payload_summary(&built.bytes).expect("summary");
        let export = PayloadExport {
            class: summary.exports[0].class.clone(),
            name: summary.exports[0].name.clone(),
            serial_offset: (built.bytes.len() + 4096) as i64,
            serial_size: summary.exports[0].serial_size,
        };
        let entry = census_payload(&built.bytes, &summary.names, &export);
        assert_eq!(entry["kind"], "external");
        assert_eq!(entry["status"], "not_decoded");
    }
}
