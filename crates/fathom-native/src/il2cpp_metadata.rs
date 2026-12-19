//! IL2CPP `global-metadata.dat` single-file census (HM-T1).
//!
//! Fathom's IL2CPP tooling consumes the metadata as a side
//! input; until this rung nothing censused the metadata file
//! itself. One observe-class tool, `census_il2cpp_metadata`,
//! reads ONE metadata file and reports it as data: header
//! magic and version, the section table with offsets and
//! sizes, the string-pool count, the image / assembly /
//! type-definition counts, and the file hash. No method-body
//! claims are made or implied: this is the header census the
//! extraction drivers otherwise re-derive by hand.
//!
//! The header layout is the publicly documented
//! `Il2CppGlobalMetadataHeader`: a little-endian magic
//! (`0xFAB11BAF`), a version word, then (offset, size) pairs
//! for the 31 sections named below, in header order. The
//! layout and the derived-count record sizes are proven on
//! estate fixtures for metadata versions 29, 30 and 31
//! (Hypnosis Master v29; the fathom-gap seat's v30/v31
//! holdings): on each, the image records' type counts sum
//! exactly to the type-definition count and the assembly
//! records' referenced-assembly counts sum exactly to the
//! referenced-assemblies table size. Any other version is
//! refused BY NAME — its header order is not assumed — and
//! a file whose head does not carry the magic (a
//! transformed/obfuscated metadata, e.g. Hypnosis2's) is
//! refused BY NAME with the observed magic stated. A count
//! whose section size is not an exact multiple of its
//! record size is reported as an anomaly with the count
//! null, never rounded into a plausible number; a failed
//! cross-check is likewise named in `anomalies`, with the
//! disagreeing sums carried in `consistency`.
//!
//! BLOCH: origin_lane=ntranch (Hypnosis Master fold-back
//! commission HM-T1), content_label=sfw for the mechanism —
//! a public-format header census; reports carry counts and
//! section geometry only.

use serde_json::{Value, json};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// The metadata magic, little-endian (`AF 1B B1 FA` on disk
/// read as a LE u32).
const METADATA_MAGIC: u32 = 0xFAB1_1BAF;

/// Metadata versions whose header order and record sizes
/// this rung has proven on estate fixtures. Any other
/// version refuses by name rather than assuming the table.
const SUPPORTED_VERSIONS: [i32; 3] = [29, 30, 31];

/// Header size in bytes: magic + version + 31 pairs.
const HEADER_BYTES: usize = 8 + 31 * 8;

/// The 31 header sections, in header order (the public
/// `Il2CppGlobalMetadataHeader` field order for the
/// supported versions).
const SECTION_NAMES: [&str; 31] = [
    "stringLiteral",
    "stringLiteralData",
    "string",
    "events",
    "properties",
    "methods",
    "parameterDefaultValues",
    "fieldDefaultValues",
    "fieldAndParameterDefaultValueData",
    "fieldMarshaledSizes",
    "parameters",
    "fields",
    "genericParameters",
    "genericParameterConstraints",
    "genericContainers",
    "nestedTypes",
    "interfaces",
    "vtableMethods",
    "interfaceOffsets",
    "typeDefinitions",
    "images",
    "assemblies",
    "fieldRefs",
    "referencedAssemblies",
    "attributeData",
    "attributeDataRange",
    "unresolvedVirtualCallParameterTypes",
    "unresolvedVirtualCallParameterRanges",
    "windowsRuntimeTypeNames",
    "windowsRuntimeStrings",
    "exportedTypeDefinitions",
];

/// `Il2CppStringLiteral` record size (length + data index).
const STRING_LITERAL_RECORD: i64 = 8;
/// `Il2CppImageDefinition` record size, proven on fixture
/// by the type-count cross-check below.
const IMAGE_RECORD: i64 = 40;
/// `Il2CppAssemblyDefinition` record size, proven on
/// fixture by the referenced-assembly cross-check below.
const ASSEMBLY_RECORD: i64 = 64;
/// `Il2CppTypeDefinition` record size, proven on fixture
/// by exact division against the image type-count sum.
const TYPE_DEFINITION_RECORD: i64 = 88;
/// Byte offset of the type count inside an image record.
const IMAGE_TYPE_COUNT_OFFSET: usize = 12;
/// Byte offset of the referenced-assembly start inside an
/// assembly record; the count follows it.
const ASSEMBLY_REF_START_OFFSET: usize = 8;

fn le_i32(bytes: &[u8], at: usize) -> Option<i32> {
    bytes
        .get(at..at + 4)
        .map(|raw| i32::from_le_bytes(raw.try_into().unwrap()))
}

/// One section's header pair.
#[derive(Clone, Copy)]
struct Section {
    name: &'static str,
    offset: i32,
    size: i32,
}

impl Section {
    fn bytes<'a>(&self, file: &'a [u8]) -> &'a [u8] {
        let start = self.offset as usize;
        let end = start + self.size as usize;
        &file[start..end]
    }
}

/// Count derived from one section: the value, or the
/// anomaly that replaces it when the section size is not
/// an exact multiple of the record size.
fn exact_count(
    section: &Section,
    record: i64,
    anomalies: &mut Vec<String>,
) -> Option<i64> {
    if i64::from(section.size) % record != 0 {
        anomalies.push(format!(
            "section {} declares {} bytes, not an exact multiple of its {}-byte record; count not derived",
            section.name, section.size, record
        ));
        return None;
    }
    Some(i64::from(section.size) / record)
}

/// The census core over one metadata file's bytes. Pure:
/// the tool wrapper adds the subject and the envelope.
fn census_metadata(bytes: &[u8]) -> Result<Value, FathomError> {
    if bytes.len() < HEADER_BYTES {
        return Err(FathomError::new(
            ErrorCode::Truncated,
            format!(
                "metadata file is {} bytes, shorter than the {HEADER_BYTES}-byte header",
                bytes.len()
            ),
        ));
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if magic != METADATA_MAGIC {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            format!(
                "metadata head magic is {magic:#010x}, not the IL2CPP metadata magic {METADATA_MAGIC:#010x}: a transformed/obfuscated metadata (or not a metadata file); refused by name, not parsed on a guess"
            ),
        ));
    }
    let version = le_i32(bytes, 4).unwrap_or(0);
    if !SUPPORTED_VERSIONS.contains(&version) {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            format!(
                "metadata version {version} is outside this rung's proven header layouts {SUPPORTED_VERSIONS:?}; refused by name, table not assumed"
            ),
        ));
    }
    let mut sections: Vec<Section> = Vec::with_capacity(SECTION_NAMES.len());
    for (index, name) in SECTION_NAMES.iter().enumerate() {
        let offset = le_i32(bytes, 8 + index * 8).unwrap_or(-1);
        let size = le_i32(bytes, 8 + index * 8 + 4).unwrap_or(-1);
        if offset < 0 || size < 0 || (size > 0 && offset as usize + size as usize > bytes.len()) {
            return Err(FathomError::new(
                ErrorCode::ArtifactIntegrityMismatch,
                format!(
                    "section {name} declares offset {offset} size {size}, outside the {}-byte file",
                    bytes.len()
                ),
            ));
        }
        sections.push(Section {
            name,
            offset,
            size,
        });
    }
    let section = |name: &str| -> Section {
        sections
            .iter()
            .find(|s| s.name == name)
            .copied()
            .expect("section names are the header table")
    };

    let mut anomalies: Vec<String> = Vec::new();

    // String pool: the non-empty NUL-terminated strings of
    // the `string` section (the name pool every index in
    // the file addresses). Empty cells are separators and
    // padding, not entries.
    let string_section = section("string");
    let string_pool_entries = string_section
        .bytes(bytes)
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .count();

    let string_literals = exact_count(&section("stringLiteral"), STRING_LITERAL_RECORD, &mut anomalies);
    let images = exact_count(&section("images"), IMAGE_RECORD, &mut anomalies);
    let assemblies = exact_count(&section("assemblies"), ASSEMBLY_RECORD, &mut anomalies);
    let type_definitions = exact_count(
        &section("typeDefinitions"),
        TYPE_DEFINITION_RECORD,
        &mut anomalies,
    );

    // Cross-check 1: the image records' type counts sum to
    // the type-definition count. Two independent reads of
    // the same population must agree exactly.
    let image_type_count_sum: Option<i64> = images.map(|count| {
        let image_section = section("images");
        let blob = image_section.bytes(bytes);
        (0..count)
            .map(|i| {
                let at = i as usize * IMAGE_RECORD as usize + IMAGE_TYPE_COUNT_OFFSET;
                le_i32(blob, at).unwrap_or(0) as i64
            })
            .sum()
    });
    let images_agree = match (image_type_count_sum, type_definitions) {
        (Some(sum), Some(types)) => {
            if sum != types {
                anomalies.push(format!(
                    "image records' type counts sum to {sum}, but the typeDefinitions section holds {types} records; the two reads of the type population disagree"
                ));
                false
            } else {
                true
            }
        }
        _ => false,
    };

    // Cross-check 2: the assembly records' referenced-
    // assembly counts sum to the referencedAssemblies
    // table's entry count (i32 indices). A record with no
    // references carries start -1 and count 0; any other
    // negative or a start/count mismatch in that pairing
    // is itself a disagreement.
    let referenced_section = section("referencedAssemblies");
    let referenced_assemblies: Option<i64> = if referenced_section.size % 4 != 0 {
        anomalies.push(format!(
            "section referencedAssemblies declares {} bytes, not an exact multiple of its 4-byte index record; count not derived",
            referenced_section.size
        ));
        None
    } else {
        Some(i64::from(referenced_section.size) / 4)
    };
    let mut assembly_reference_count_sum: Option<i64> = None;
    let mut sentinel_violation: Option<String> = None;
    if let Some(count) = assemblies {
        let assembly_section = section("assemblies");
        let blob = assembly_section.bytes(bytes);
        let mut sum: i64 = 0;
        for i in 0..count {
            let base = i as usize * ASSEMBLY_RECORD as usize;
            let start = le_i32(blob, base + ASSEMBLY_REF_START_OFFSET).unwrap_or(0);
            let ref_count = le_i32(blob, base + ASSEMBLY_REF_START_OFFSET + 4).unwrap_or(0);
            if ref_count < 0 || (start == -1) != (ref_count == 0) {
                sentinel_violation = Some(format!(
                    "assembly record {i} carries referenced-assembly start {start} with count {ref_count}; the no-references sentinel is start -1 with count 0, and no other negative or unpaired shape is lawful"
                ));
                break;
            }
            sum += i64::from(ref_count);
        }
        if sentinel_violation.is_none() {
            assembly_reference_count_sum = Some(sum);
        }
    }
    if let Some(violation) = &sentinel_violation {
        anomalies.push(violation.clone());
    }
    let assemblies_agree = match (assembly_reference_count_sum, referenced_assemblies) {
        (Some(sum), Some(entries)) => {
            if sum != entries {
                anomalies.push(format!(
                    "assembly records' referenced-assembly counts sum to {sum}, but the referencedAssemblies section holds {entries} entries; the two reads disagree"
                ));
                false
            } else {
                true
            }
        }
        _ => false,
    };

    let count_json = |value: Option<i64>| match value {
        Some(v) => json!(v),
        None => Value::Null,
    };
    Ok(json!({
        "magic": format!("{METADATA_MAGIC:#010x}"),
        "version": version,
        "header_bytes": HEADER_BYTES,
        "file_size": bytes.len(),
        "sections": sections
            .iter()
            .map(|s| json!({"name": s.name, "offset": s.offset, "size": s.size}))
            .collect::<Vec<_>>(),
        "counts": {
            "string_literals": count_json(string_literals),
            "string_pool_entries": string_pool_entries,
            "images": count_json(images),
            "assemblies": count_json(assemblies),
            "type_definitions": count_json(type_definitions),
        },
        "consistency": {
            "image_type_count_sum": count_json(image_type_count_sum),
            "type_definitions": count_json(type_definitions),
            "images_agree": images_agree,
            "assembly_reference_count_sum": count_json(assembly_reference_count_sum),
            "referenced_assemblies": count_json(referenced_assemblies),
            "assemblies_agree": assemblies_agree,
        },
        "anomalies": anomalies,
    }))
}

/// Census one IL2CPP `global-metadata.dat`: header,
/// section table, string-pool count, image / assembly /
/// type-definition counts, file hash — as data. A
/// transformed metadata or an unproven version refuses by
/// name.
pub fn census_il2cpp_metadata(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    if !target.is_file() {
        return Err(FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "il2cpp metadata target {} is not a file",
                target.display()
            ),
        ));
    }
    let bytes = std::fs::read(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read {}: {error}", target.display()),
        )
    })?;
    let mut census = census_metadata(&bytes)?;
    let subject = subject_for_file(&target)?;
    if let Some(object) = census.as_object_mut() {
        object.insert("file".to_string(), json!(target.display().to_string()));
        object.insert("sha256".to_string(), json!(subject.sha256));
    }
    let mut evidence_record = Evidence::new("census_il2cpp_metadata", "unity");
    evidence_record.subject = Some(subject);
    evidence_record.add_finding(Finding::new(
        "il2cpp_metadata_census",
        Confidence::Observed,
        census,
    ));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic v29 metadata: sections laid out
    /// contiguously after the header, carrying 2 string
    /// literals, a 3-entry string pool (with an empty cell
    /// that must not count), 2 images whose type counts
    /// (3 + 4) meet 7 type definitions, and 1 assembly
    /// referencing 2 assemblies.
    fn fixture() -> Vec<u8> {
        let mut section_data: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut strings = Vec::new();
        strings.extend_from_slice(b"alpha\0");
        strings.extend_from_slice(b"\0"); // empty cell: not an entry
        strings.extend_from_slice(b"beta\0");
        strings.extend_from_slice(b"gamma\0");
        section_data.push(("string", strings));
        section_data.push(("stringLiteral", vec![0u8; 16]));
        let mut images = Vec::new();
        for type_count in [3_i32, 4] {
            let mut record = vec![0u8; IMAGE_RECORD as usize];
            record[IMAGE_TYPE_COUNT_OFFSET..IMAGE_TYPE_COUNT_OFFSET + 4]
                .copy_from_slice(&type_count.to_le_bytes());
            images.extend_from_slice(&record);
        }
        section_data.push(("images", images));
        section_data.push((
            "typeDefinitions",
            vec![0u8; 7 * TYPE_DEFINITION_RECORD as usize],
        ));
        let mut assembly = vec![0u8; ASSEMBLY_RECORD as usize];
        assembly[ASSEMBLY_REF_START_OFFSET..ASSEMBLY_REF_START_OFFSET + 4]
            .copy_from_slice(&0_i32.to_le_bytes());
        assembly[ASSEMBLY_REF_START_OFFSET + 4..ASSEMBLY_REF_START_OFFSET + 8]
            .copy_from_slice(&2_i32.to_le_bytes());
        section_data.push(("assemblies", assembly));
        section_data.push(("referencedAssemblies", vec![0u8; 8]));

        let mut out = vec![0u8; HEADER_BYTES];
        out[0..4].copy_from_slice(&METADATA_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&29_i32.to_le_bytes());
        let mut pairs: Vec<(i32, i32)> = vec![(0, 0); SECTION_NAMES.len()];
        for (name, data) in &section_data {
            let index = SECTION_NAMES.iter().position(|n| n == name).unwrap();
            pairs[index] = (out.len() as i32, data.len() as i32);
            out.extend_from_slice(data);
        }
        for (index, (offset, size)) in pairs.iter().enumerate() {
            out[8 + index * 8..8 + index * 8 + 4].copy_from_slice(&offset.to_le_bytes());
            out[8 + index * 8 + 4..8 + index * 8 + 8].copy_from_slice(&size.to_le_bytes());
        }
        out
    }

    #[test]
    fn census_counts_and_cross_checks() {
        let census = census_metadata(&fixture()).expect("fixture censuses");
        assert_eq!(census["version"], 29);
        assert_eq!(census["counts"]["string_literals"], 2);
        assert_eq!(census["counts"]["string_pool_entries"], 3);
        assert_eq!(census["counts"]["images"], 2);
        assert_eq!(census["counts"]["assemblies"], 1);
        assert_eq!(census["counts"]["type_definitions"], 7);
        assert_eq!(census["consistency"]["images_agree"], true);
        assert_eq!(census["consistency"]["assemblies_agree"], true);
        assert_eq!(census["anomalies"], json!([]));
        assert_eq!(census["sections"].as_array().unwrap().len(), 31);
    }

    #[test]
    fn transformed_metadata_refuses_by_name() {
        let mut bytes = fixture();
        bytes[0..4].copy_from_slice(&0x375c_0b2cu32.to_le_bytes());
        let error = census_metadata(&bytes).expect_err("transformed head must refuse");
        assert!(error.message.contains("transformed"), "{}", error.message);
    }

    #[test]
    fn unproven_version_refuses_by_name() {
        let mut bytes = fixture();
        bytes[4..8].copy_from_slice(&39_i32.to_le_bytes());
        let error = census_metadata(&bytes).expect_err("v39 must refuse");
        assert!(error.message.contains("39"), "{}", error.message);
    }

    #[test]
    fn inexact_section_size_is_an_anomaly_not_a_count() {
        let mut bytes = fixture();
        // Corrupt the images pair: 41 bytes is not a whole
        // number of 40-byte records.
        let index = SECTION_NAMES.iter().position(|n| *n == "images").unwrap();
        bytes[8 + index * 8 + 4..8 + index * 8 + 8].copy_from_slice(&41_i32.to_le_bytes());
        let census = census_metadata(&bytes).expect("census still reports");
        assert_eq!(census["counts"]["images"], Value::Null);
        assert_eq!(census["consistency"]["images_agree"], false);
        assert!(
            census["anomalies"][0]
                .as_str()
                .unwrap()
                .contains("images"),
            "{}",
            census["anomalies"]
        );
    }
}
