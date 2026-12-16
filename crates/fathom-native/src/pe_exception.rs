//! PE exception-directory census: where a PE's
//! exception (RUNTIME_FUNCTION) table actually lives,
//! and whether the section named for it (`.pdata`)
//! agrees.
//!
//! The parse reads the exception *data directory*,
//! never the `.pdata` section by name: a protected PE
//! can relocate the genuine table into an
//! innocuously-named section and leave `.pdata` as
//! high-entropy filler (the ZZZ `GameAssembly.dll`
//! finding, D5 rung of the ZZZ RE programme: the real
//! 1,447,177-entry table sits in a section named
//! `.upx0`; the nominal `.pdata` fails every validity
//! check). A tool that trusts the section name
//! consumes the filler and reports nonsense with
//! confidence.
//!
//! Report shape, per file: the section table (names,
//! sizes, entropy and its class), all sixteen data
//! directories (RVA, size, containing section), a
//! validity parse of the RUNTIME_FUNCTION table at
//! the directory-declared location and at the
//! `.pdata` section's raw bytes, and one divergence
//! verdict — `agree` (the directory's table lives in
//! `.pdata` and parses valid), `relocated` (it parses
//! valid but lives in a differently-named section:
//! the protection-marker signal), or `invalid` (the
//! declared content fails the validity checks). The
//! counts behind the verdict are always reported, so
//! the verdict is never a bare label.
//!
//! Validity checks (the D5 `rf_parse.py` set): the
//! declared size is an exact multiple of the 12-byte
//! entry; BeginAddress values are sorted
//! non-decreasing; every entry has EndAddress >
//! BeginAddress; Begin, End and UnwindInfo addresses
//! all fall inside the image extent derived from the
//! section table. The target is read, never executed.

use serde_json::{Value, json};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::FathomError;
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

use crate::resources::{PeHead, PeSection, parse_pe, shannon_entropy};

/// Data-directory index of the exception directory.
const EXCEPTION_DIRECTORY_INDEX: usize = 3;
/// Data-directory index of the security directory,
/// whose address field is a file offset, not an RVA.
const SECURITY_DIRECTORY_INDEX: usize = 4;
/// One RUNTIME_FUNCTION entry: three u32 RVAs.
const RUNTIME_FUNCTION_BYTES: usize = 12;
/// The section name that conventionally claims the
/// exception table.
const CLAIMING_SECTION_NAME: &str = ".pdata";

/// Standard names for the sixteen data directories.
const DIRECTORY_NAMES: [&str; 16] = [
    "export",
    "import",
    "resource",
    "exception",
    "security",
    "basereloc",
    "debug",
    "architecture",
    "global_ptr",
    "tls",
    "load_config",
    "bound_import",
    "iat",
    "delay_import",
    "com_descriptor",
    "reserved",
];

/// The entropy band of one section's raw bytes.
/// Bands are descriptive, never verdicts: table data
/// measures structured, compressed or encrypted
/// filler measures near_random.
fn entropy_class(entropy: f64, present: usize) -> &'static str {
    if present == 0 {
        "empty"
    } else if entropy < 1.0 {
        "sparse"
    } else if entropy < 6.5 {
        "structured"
    } else if entropy < 7.7 {
        "dense"
    } else {
        "near_random"
    }
}

/// The raw bytes of one section that are present in
/// the file (a section can declare more than the
/// file holds; the present prefix is what is read).
fn section_bytes<'a>(bytes: &'a [u8], section: &PeSection) -> &'a [u8] {
    let start = section.raw_pointer as usize;
    if start >= bytes.len() {
        return &[];
    }
    let end = (start + section.raw_size as usize).min(bytes.len());
    &bytes[start..end]
}

/// The section whose virtual span contains an RVA,
/// under the same span rule `rva_to_offset` applies.
fn containing_section<'a>(head: &'a PeHead, rva: u32) -> Option<&'a PeSection> {
    head.sections.iter().find(|section| {
        let span = section.virtual_size.max(section.raw_size);
        rva >= section.virtual_address && rva < section.virtual_address + span
    })
}

/// The image extent derived from the section table:
/// the end of the furthest section span. Begin, End
/// and Unwind addresses of a genuine table fall
/// below it.
fn image_extent(head: &PeHead) -> u32 {
    head.sections
        .iter()
        .map(|section| section.virtual_address + section.virtual_size.max(section.raw_size))
        .max()
        .unwrap_or(0)
}

/// One validity parse of a candidate RUNTIME_FUNCTION
/// table region.
#[derive(Default)]
struct TableParse {
    /// Whole 12-byte entries in the region.
    entries: u64,
    /// Declared bytes past the last whole entry.
    remainder_bytes: u64,
    /// Entries whose BeginAddress is below the
    /// previous entry's.
    sort_violations: u64,
    /// Entries with a Begin, End or Unwind address
    /// outside the image extent.
    range_violations: u64,
    /// Entries with EndAddress <= BeginAddress.
    end_begin_violations: u64,
    /// BeginAddress of the first and last entries,
    /// in table order.
    first_begin: Option<u32>,
    last_begin: Option<u32>,
    /// The declared region overruns the bytes the
    /// file actually holds.
    truncated: bool,
    /// Every check passed.
    valid: bool,
}

/// Parse `region` as a RUNTIME_FUNCTION table.
/// `declared_size` is what the directory (or the
/// section header) claims; `region` is the bytes
/// present, which can be shorter.
fn parse_runtime_function_table(region: &[u8], declared_size: u64, extent: u32) -> TableParse {
    let mut parse = TableParse {
        entries: (region.len() / RUNTIME_FUNCTION_BYTES) as u64,
        remainder_bytes: declared_size % RUNTIME_FUNCTION_BYTES as u64,
        truncated: declared_size > region.len() as u64,
        ..Default::default()
    };
    let mut previous_begin: Option<u32> = None;
    for index in 0..parse.entries as usize {
        let at = index * RUNTIME_FUNCTION_BYTES;
        let begin = u32::from_le_bytes(region[at..at + 4].try_into().unwrap());
        let end = u32::from_le_bytes(region[at + 4..at + 8].try_into().unwrap());
        let unwind = u32::from_le_bytes(region[at + 8..at + 12].try_into().unwrap());
        if parse.first_begin.is_none() {
            parse.first_begin = Some(begin);
        }
        parse.last_begin = Some(begin);
        if let Some(previous) = previous_begin {
            if begin < previous {
                parse.sort_violations += 1;
            }
        }
        previous_begin = Some(begin);
        if end <= begin {
            parse.end_begin_violations += 1;
        }
        if begin >= extent || end > extent || unwind >= extent {
            parse.range_violations += 1;
        }
    }
    parse.valid = !parse.truncated
        && parse.remainder_bytes == 0
        && parse.entries > 0
        && parse.sort_violations == 0
        && parse.range_violations == 0
        && parse.end_begin_violations == 0;
    parse
}

/// The JSON form of one table parse.
fn table_parse_json(parse: &TableParse) -> Value {
    json!({
        "end_begin_violations": parse.end_begin_violations,
        "entries": parse.entries,
        "first_begin": parse.first_begin,
        "last_begin": parse.last_begin,
        "range_violations": parse.range_violations,
        "remainder_bytes": parse.remainder_bytes,
        "sort_violations": parse.sort_violations,
        "truncated": parse.truncated,
        "valid": parse.valid,
    })
}

/// `census_pe_exception_directory`: census one PE
/// file's exception directory against its section
/// table.
pub fn census_pe_exception_directory(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            fathom_core::error::ErrorCode::TargetUnavailable,
            format!("cannot read target: {error}"),
        )
    })?;
    let head = parse_pe(&bytes)?;
    let extent = image_extent(&head);
    let mut unknowns: Vec<(String, String)> = Vec::new();

    let sections: Vec<Value> = head
        .sections
        .iter()
        .map(|section| {
            let present = section_bytes(&bytes, section);
            let entropy = shannon_entropy(present);
            json!({
                "entropy": (entropy * 10_000.0).round() / 10_000.0 + 0.0,
                "entropy_class": entropy_class(entropy, present.len()),
                "name": section.name,
                "raw_pointer": section.raw_pointer,
                "raw_size": section.raw_size,
                "virtual_address": section.virtual_address,
                "virtual_size": section.virtual_size,
            })
        })
        .collect();

    let directories: Vec<Value> = head
        .directories
        .iter()
        .enumerate()
        .map(|(index, (rva, size))| {
            let is_security = index == SECURITY_DIRECTORY_INDEX;
            json!({
                "address_kind": if is_security { "file_offset" } else { "rva" },
                "containing_section": if is_security || *rva == 0 {
                    Value::Null
                } else {
                    containing_section(&head, *rva)
                        .map(|section| json!(section.name))
                        .unwrap_or(Value::Null)
                },
                "index": index,
                "name": DIRECTORY_NAMES[index],
                "rva": rva,
                "size": size,
            })
        })
        .collect();

    let exception = match head.directory(EXCEPTION_DIRECTORY_INDEX) {
        None => {
            unknowns.push((
                "exception directory".to_string(),
                "the PE carries no exception data directory; there is no \
                 RUNTIME_FUNCTION table to assess, so no divergence verdict \
                 is claimed"
                    .to_string(),
            ));
            Value::Null
        }
        Some((rva, size)) => {
            let containing = containing_section(&head, rva);
            let (directory_parse, mapped) = match head.rva_to_offset(rva) {
                Some(offset) => {
                    let end = (offset + size as usize).min(bytes.len());
                    (
                        parse_runtime_function_table(&bytes[offset..end], u64::from(size), extent),
                        true,
                    )
                }
                None => (
                    TableParse {
                        truncated: true,
                        ..Default::default()
                    },
                    false,
                ),
            };
            let claimed = head
                .sections
                .iter()
                .find(|section| section.name == CLAIMING_SECTION_NAME);
            let claimed_parse = claimed.map(|section| {
                let present = section_bytes(&bytes, section);
                parse_runtime_function_table(present, u64::from(section.raw_size), extent)
            });
            if claimed.is_none() {
                unknowns.push((
                    "name-claimed section".to_string(),
                    format!(
                        "no section named {CLAIMING_SECTION_NAME} exists; the \
                         claimed-location parse has no subject"
                    ),
                ));
            }
            let verdict = if !directory_parse.valid {
                "invalid"
            } else if containing.map(|section| section.name.as_str()) == Some(CLAIMING_SECTION_NAME)
            {
                "agree"
            } else {
                "relocated"
            };
            json!({
                "claimed_section": {
                    "name": CLAIMING_SECTION_NAME,
                    "parse": claimed_parse.as_ref().map(table_parse_json),
                    "present": claimed.is_some(),
                },
                "containing_section": containing
                    .map(|section| json!(section.name))
                    .unwrap_or(Value::Null),
                "directory_parse": table_parse_json(&directory_parse),
                "mapped": mapped,
                "rva": rva,
                "size": size,
                "verdict": verdict,
            })
        }
    };

    let record = json!({
        "arch": head.arch(),
        "characteristics": format!("0x{:04x}", head.characteristics),
        "directories": directories,
        "dotnet": head.dotnet,
        "exception_directory": exception,
        "image_extent": extent,
        "is_64": head.is_64,
        "machine": format!("0x{:04x}", head.machine),
        "sections": sections,
    });
    let document = json!({"pe_exception_census": record.clone()});
    let mut evidence = Evidence::new("census_pe_exception_directory", "pe");
    evidence.subject = Some(subject);
    let (digest, retention_note) =
        match proof::retain_export(config, &subject_sha256, "pe_exception_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut facts = record;
    facts["export_digest"] = match &digest {
        Some(digest) => json!(digest),
        None => Value::Null,
    };
    evidence.add_finding(Finding::new(
        "pe_exception_census",
        Confidence::Observed,
        facts,
    ));
    if let Some(note) = retention_note {
        unknowns.push((
            "retention".to_string(),
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        ));
    }
    for (aspect, reason) in unknowns {
        evidence.add_unknown(aspect, reason);
    }
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn w32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    /// One RUNTIME_FUNCTION table from (begin, end,
    /// unwind) triples.
    fn rf_table(entries: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (begin, end, unwind) in entries {
            w32(&mut out, *begin);
            w32(&mut out, *end);
            w32(&mut out, *unwind);
        }
        out
    }

    /// A PE32+ x86-64 with the given sections —
    /// (name, virtual address, raw bytes) — laid out
    /// from file offset 0x400, and the given exception
    /// directory (RVA, size) when set.
    fn build_pe(sections: &[(&str, u32, Vec<u8>)], exception: Option<(u32, u32)>) -> Vec<u8> {
        let mut out = vec![0_u8; 0x400];
        out[0..2].copy_from_slice(b"MZ");
        out[0x3c..0x40].copy_from_slice(&128_u32.to_le_bytes());
        out[128..132].copy_from_slice(b"PE\0\0");
        let coff = 132;
        out[coff..coff + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
        out[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        out[coff + 16..coff + 18].copy_from_slice(&240_u16.to_le_bytes());
        out[coff + 18..coff + 20].copy_from_slice(&0x2022_u16.to_le_bytes());
        let opt = coff + 20;
        out[opt..opt + 2].copy_from_slice(&0x20b_u16.to_le_bytes());
        out[opt + 68..opt + 70].copy_from_slice(&3_u16.to_le_bytes());
        out[opt + 70..opt + 72].copy_from_slice(&0x4140_u16.to_le_bytes());
        out[opt + 108..opt + 112].copy_from_slice(&16_u32.to_le_bytes());
        if let Some((rva, size)) = exception {
            let entry = opt + 112 + EXCEPTION_DIRECTORY_INDEX * 8;
            out[entry..entry + 4].copy_from_slice(&rva.to_le_bytes());
            out[entry + 4..entry + 8].copy_from_slice(&size.to_le_bytes());
        }
        let headers = opt + 240;
        let mut raw_pointer = 0x400_u32;
        for (index, (name, va, data)) in sections.iter().enumerate() {
            let at = headers + 40 * index;
            let mut name_bytes = [0_u8; 8];
            name_bytes[..name.len()].copy_from_slice(name.as_bytes());
            out[at..at + 8].copy_from_slice(&name_bytes);
            out[at + 8..at + 12].copy_from_slice(&(data.len() as u32).to_le_bytes());
            out[at + 12..at + 16].copy_from_slice(&va.to_le_bytes());
            out[at + 16..at + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
            out[at + 20..at + 24].copy_from_slice(&raw_pointer.to_le_bytes());
            raw_pointer += data.len() as u32;
        }
        out.resize(raw_pointer as usize, 0);
        let mut raw_pointer = 0x400_u32;
        for (_, _, data) in sections {
            let at = raw_pointer as usize;
            out[at..at + data.len()].copy_from_slice(data);
            raw_pointer += data.len() as u32;
        }
        out
    }

    fn run_census(test_name: &str, bytes: &[u8]) -> (PathBuf, Value) {
        let (root, result) = run_result(test_name, bytes);
        (root, result.unwrap())
    }

    fn run_result(test_name: &str, bytes: &[u8]) -> (PathBuf, Result<Value, FathomError>) {
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.dll");
        fs::write(&target, bytes).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": target.display().to_string()});
        (
            root,
            census_pe_exception_directory(&Registry::new(), &config, &args),
        )
    }

    fn facts(value: &Value) -> &Value {
        &value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "pe_exception_census")
            .expect("pe_exception_census finding")["facts"]
    }

    /// A valid three-entry table over the fixture
    /// extent (sections end at 0x2024).
    fn valid_table() -> Vec<u8> {
        rf_table(&[
            (0x1000, 0x1010, 0x2000),
            (0x1010, 0x1020, 0x2000),
            (0x1020, 0x1030, 0x2000),
        ])
    }

    #[test]
    fn agree_when_the_table_lives_in_pdata_and_parses() {
        let bytes = build_pe(
            &[
                (".text", 0x1000, vec![0xcc; 64]),
                (".pdata", 0x2000, valid_table()),
            ],
            Some((0x2000, 36)),
        );
        let (_root, value) = run_census("agree", &bytes);
        let exception = &facts(&value)["exception_directory"];
        assert_eq!(exception["verdict"], "agree");
        assert_eq!(exception["containing_section"], ".pdata");
        assert_eq!(exception["directory_parse"]["entries"], 3);
        assert_eq!(exception["directory_parse"]["valid"], true);
        assert_eq!(exception["claimed_section"]["parse"]["valid"], true);
    }

    #[test]
    fn relocated_when_the_table_lives_under_another_name() {
        // The .pdata bytes fail validity on their
        // first entry (End below Begin, Begin outside
        // the image extent); the genuine table lives
        // in a section named .upx0 — the D5 shape.
        let filler = rf_table(&[(0x9000, 0x1000, 0x2000); 3]);
        let genuine = rf_table(&[(0x1000, 0x1010, 0x2000), (0x1010, 0x1020, 0x2000)]);
        let bytes = build_pe(
            &[
                (".text", 0x1000, vec![0xcc; 64]),
                (".pdata", 0x2000, filler),
                (".upx0", 0x3000, genuine),
            ],
            Some((0x3000, 24)),
        );
        let (_root, value) = run_census("relocated", &bytes);
        let exception = &facts(&value)["exception_directory"];
        assert_eq!(exception["verdict"], "relocated");
        assert_eq!(exception["containing_section"], ".upx0");
        assert_eq!(exception["directory_parse"]["entries"], 2);
        assert_eq!(exception["directory_parse"]["valid"], true);
        assert_eq!(exception["claimed_section"]["present"], true);
        assert_eq!(exception["claimed_section"]["parse"]["valid"], false);
    }

    #[test]
    fn invalid_when_the_declared_table_fails_validity() {
        // Out-of-order Begin values and an entry whose
        // End is below its Begin, at the very location
        // the directory declares inside .pdata.
        let corrupt = rf_table(&[(0x1020, 0x1030, 0x2000), (0x1000, 0x0ff0, 0x2000)]);
        let bytes = build_pe(
            &[
                (".text", 0x1000, vec![0xcc; 64]),
                (".pdata", 0x2000, corrupt),
            ],
            Some((0x2000, 24)),
        );
        let (_root, value) = run_census("invalid", &bytes);
        let exception = &facts(&value)["exception_directory"];
        assert_eq!(exception["verdict"], "invalid");
        let parse = &exception["directory_parse"];
        assert_eq!(parse["valid"], false);
        assert!(parse["sort_violations"].as_u64().unwrap() >= 1);
        assert!(parse["end_begin_violations"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn absent_directory_claims_no_verdict() {
        let bytes = build_pe(&[(".text", 0x1000, vec![0xcc; 64])], None);
        let (_root, value) = run_census("absent", &bytes);
        assert!(facts(&value)["exception_directory"].is_null());
        assert!(
            value["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|unknown| unknown["aspect"] == "exception directory")
        );
    }

    #[test]
    fn twin_runs_are_byte_identical() {
        let bytes = build_pe(
            &[
                (".text", 0x1000, vec![0xcc; 64]),
                (".pdata", 0x2000, valid_table()),
            ],
            Some((0x2000, 36)),
        );
        let (_root, first) = run_census("twin", &bytes);
        let (_root, second) = run_census("twin", &bytes);
        assert_eq!(first.to_string(), second.to_string());
    }

    #[test]
    fn adversarial_not_a_pe_is_refused() {
        let (_root, result) = run_result("notape", b"definitely not a PE file");
        assert!(result.is_err());
    }
}
