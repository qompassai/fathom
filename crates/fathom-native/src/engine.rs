//! The Ghidra engine seam: locate `analyzeHeadless`, run the
//! batch export (SPEC §9.1), and parse its one JSON document.
//!
//! Projects are cached per subject SHA-256 under the state dir:
//! the first call imports and analyzes; later calls re-open the
//! project read-only-ish with `-noanalysis` and run only the
//! export script. The export file's presence is the success
//! signal — analyzeHeadless exits 0 even when a script fails.
//!
//! Ghidra's headless launcher validates the project location's
//! literal path and aborts on any element starting with '.'
//! (`Path element starting with '.' is not permitted`), so a
//! project can never be hosted under the XDG state default
//! (~/.local/state/fathom) or any ~/.local/share seat. When the
//! state dir's path is unusable that way, the project — only the
//! project; exports and retained evidence stay in the state
//! dir — is hosted under the Ghidra project root instead
//! ([`ghidra_project_root`]): the `ghidra_project_dir` config
//! field, else `FATHOM_GHIDRA_PROJECT_DIR`, else
//! `$HOME/fathom-ghidra-projects`. Dot-free state dirs keep the
//! historical in-state location exactly.

use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::sha256_hex;
use fathom_core::limits::{
    GHIDRA_FIRST_IMPORT_TIMEOUT_SECS, GHIDRA_TIMEOUT_SECS, OUTPUT_BYTES_MAX,
};
use fathom_core::process::{ProcessSpec, run};
use fathom_core::proof::retained_export_path;

use crate::sections::{
    AddressFacts, ByteSearch, CallGraph, DecompileRow, Detail, Disassembly, InstructionSearch,
    ProgramFacts, TransferFacts, Types,
};

/// Locate Ghidra's `analyzeHeadless`: explicit config first,
/// then `FATHOM_GHIDRA_HEADLESS`, then `$PATH`, then the Arch
/// package location. Returns the first candidate that exists.
pub fn locate_headless(config: &Config) -> Option<PathBuf> {
    if let Some(path) = &config.ghidra_headless
        && path.exists()
    {
        return Some(path.clone());
    }
    if let Ok(path) = std::env::var("FATHOM_GHIDRA_HEADLESS") {
        let candidate = PathBuf::from(path);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in ["ghidra-analyzeHeadless", "analyzeHeadless"] {
                let candidate = dir.join(name);
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }
    let packaged = PathBuf::from("/opt/ghidra/support/analyzeHeadless");
    if packaged.exists() {
        return Some(packaged);
    }
    None
}

/// Directory holding `FathomExportAnalysis.java`: the
/// `FATHOM_GHIDRA_SCRIPT_DIR` override, else the crate's bundled
/// `ghidra/` directory (in-repo and dev builds).
pub(crate) fn locate_script_dir() -> Result<PathBuf, FathomError> {
    if let Ok(dir) = std::env::var("FATHOM_GHIDRA_SCRIPT_DIR") {
        let candidate = PathBuf::from(dir);
        if candidate.join("FathomExportAnalysis.java").exists() {
            return Ok(candidate);
        }
    }
    let bundled = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ghidra");
    if bundled.join("FathomExportAnalysis.java").exists() {
        return Ok(bundled);
    }
    Err(FathomError::new(
        ErrorCode::ProviderUnavailable,
        "FathomExportAnalysis.java not found (set FATHOM_GHIDRA_SCRIPT_DIR)",
    ))
}

/// The per-subject cache directory (not created): where every
/// cached export for `subject_sha256` lives, and where the
/// project lives too when the path is usable for Ghidra.
pub fn cache_dir_for(config: &Config, subject_sha256: &str) -> PathBuf {
    config
        .state_dir
        .join("ghidra")
        .join(&subject_sha256[..subject_sha256.len().min(32)])
}

/// Environment variable naming the Ghidra project root, the
/// relocation target for projects whose state-dir path Ghidra
/// refuses. Mirrors the `FATHOM_GHIDRA_HEADLESS` pattern.
pub const GHIDRA_PROJECT_DIR_ENV_VAR: &str = "FATHOM_GHIDRA_PROJECT_DIR";

/// The root under which relocated Ghidra projects are hosted,
/// one `<subject-sha-32>/project` per subject. Resolution:
/// the `ghidra_project_dir` config field, then
/// `FATHOM_GHIDRA_PROJECT_DIR`, then `$HOME/fathom-ghidra-projects`
/// (a temp-dir fallback when no home is known). The default is
/// dot-free by construction on any ordinary home path; a root
/// that itself contains a dot-prefixed element is refused at
/// project resolution, never silently used.
pub fn ghidra_project_root(config: &Config) -> PathBuf {
    if let Some(dir) = &config.ghidra_project_dir {
        return dir.clone();
    }
    if let Ok(dir) = std::env::var(GHIDRA_PROJECT_DIR_ENV_VAR)
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join("fathom-ghidra-projects");
    }
    std::env::temp_dir().join("fathom-ghidra-projects")
}

/// Where the Ghidra project for one subject is hosted. The
/// historical location — the subject's cache dir under the
/// state dir — is kept whenever Ghidra can host a project
/// there. When it cannot (the state path carries a
/// dot-prefixed element, as the XDG default and every
/// ~/.local/share seat do), the project relocates under
/// [`ghidra_project_root`]; exports and retained evidence
/// never move. A relocation root that is itself unusable is a
/// `configuration_invalid` naming both paths, not a launch
/// Ghidra would abort.
pub fn project_dir_for(config: &Config, subject_sha256: &str) -> Result<PathBuf, FathomError> {
    let native = cache_dir_for(config, subject_sha256).join("project");
    if ghidra_unusable_path_element(&native).is_none() {
        return Ok(native);
    }
    let relocated = ghidra_project_root(config)
        .join(&subject_sha256[..subject_sha256.len().min(32)])
        .join("project");
    match ghidra_unusable_path_element(&relocated) {
        None => Ok(relocated),
        Some(element) => Err(FathomError::new(
            ErrorCode::ConfigurationInvalid,
            format!(
                "Ghidra cannot host its project at {} (path element \
                 '{}' starts with '.'), and the relocation target {} \
                 is unusable the same way (element '{element}')",
                native.display(),
                ghidra_unusable_path_element(&native).unwrap_or_else(|| ".".to_string()),
                relocated.display(),
            ),
        )
        .with_remediation(
            "Set ghidra_project_dir in the fathom config (or \
             FATHOM_GHIDRA_PROJECT_DIR) to a path with no \
             dot-prefixed elements; projects relocate there while \
             exports stay in state_dir.",
        )),
    }
}

/// The first element of `path` that Ghidra's project locator
/// would reject, if any. Ghidra validates every element of a
/// project location with `NamingUtilities.checkName`, which
/// refuses names starting with '.'; a literal `.` or `..` element
/// fails the same check. Root and ordinary elements are fine.
fn ghidra_unusable_path_element(path: &Path) -> Option<String> {
    use std::path::Component;
    for component in path.components() {
        match component {
            Component::CurDir => return Some(".".to_string()),
            Component::ParentDir => return Some("..".to_string()),
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                if name.starts_with('.') {
                    return Some(name.into_owned());
                }
            }
            Component::Prefix(_) | Component::RootDir => {}
        }
    }
    None
}

/// The provider bound for one headless run, seconds. A first
/// import runs full auto-analysis and gets the first-import
/// bound; a run against an already-imported project only
/// re-exports and keeps the default bound (SPEC §8, D-241).
fn provider_timeout_secs(first_import: bool) -> u64 {
    if first_import {
        GHIDRA_FIRST_IMPORT_TIMEOUT_SECS
    } else {
        GHIDRA_TIMEOUT_SECS
    }
}

/// SHA-256 of the export script the engine will run.
pub(crate) fn script_digest(script_dir: &Path) -> Result<String, FathomError> {
    let bytes = fs::read(script_dir.join("FathomExportAnalysis.java")).map_err(|e| {
        FathomError::new(
            ErrorCode::ProviderUnavailable,
            format!("cannot read FathomExportAnalysis.java: {e}"),
        )
    })?;
    Ok(sha256_hex(&bytes))
}

/// Run (or reuse) the export for one subject and mode.
pub fn run_export(
    config: &Config,
    subject: &Path,
    subject_sha256: &str,
    mode: &str,
    target: Option<&str>,
) -> Result<Export, FathomError> {
    let cache_dir = cache_dir_for(config, subject_sha256);
    fs::create_dir_all(&cache_dir).map_err(|e| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot create Ghidra cache dir: {e}"),
        )
    })?;
    // The cache key binds the export to the script that wrote it: a
    // changed script (new sections, new semantics) means a fresh
    // export, never a stale document under the same name.
    let script_dir = locate_script_dir()?;
    let script_key = script_digest(&script_dir)?;
    let mode_key = match target {
        Some(name) => format!("{mode}-{}", &sha256_hex(name.as_bytes())[..12]),
        None => mode.to_string(),
    };
    // The retained-evidence name (SPEC §9.1): the ledger reads
    // the export from `retained_export_path`, which carries no
    // script suffix, so a produced export is retained under
    // that name as well (CORE-F1). The script-suffixed file
    // stays the engine's freshness cache; the retained copy
    // is refreshed whenever a run produces or reuses an
    // export, and the ledger's digest binding is what keeps
    // a stale retained copy from verifying against a proof
    // bound to a different export.
    let retained_file = retained_export_path(config, subject_sha256, &mode_key);
    let mode_key = format!("{mode_key}-s{}", &script_key[..12]);
    let export_file = cache_dir.join(format!("export-{mode_key}.json"));
    if export_file.exists() {
        let export = read_export(&export_file)?;
        retain_canonical(&export_file, &retained_file);
        return Ok(export);
    }
    let headless = locate_headless(config).ok_or_else(|| {
        FathomError::new(
            ErrorCode::ProviderUnavailable,
            "Ghidra analyzeHeadless not found",
        )
        .with_remediation("Install Ghidra 12 or set ghidra_headless / FATHOM_GHIDRA_HEADLESS.")
    })?;
    let export_dir = cache_dir.join(format!("out-{mode_key}"));
    fs::create_dir_all(&export_dir).map_err(|e| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot create export dir: {e}"),
        )
    })?;
    // The project location resolves through `project_dir_for`:
    // under the state dir when Ghidra can host it there, under
    // the relocation root when the state path carries a
    // dot-prefixed element (the XDG default always does).
    let project_dir = project_dir_for(config, subject_sha256)?;
    // analyzeHeadless creates the project inside the location but
    // refuses a location directory that does not exist yet.
    fs::create_dir_all(&project_dir).map_err(|e| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot create project dir: {e}"),
        )
    })?;
    let program_name = subject
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "program".to_string());
    // The project's presence is the first-import distinction: no
    // `.gpr` yet means this run pays full auto-analysis, which is
    // what the first-import bound exists for (D-241).
    let first_import = !project_dir.join("fathom.gpr").exists();
    let mut args: Vec<String> = vec![project_dir.display().to_string(), "fathom".to_string()];
    if first_import {
        args.push("-import".to_string());
        args.push(subject.display().to_string());
    } else {
        args.push("-process".to_string());
        args.push(program_name);
        args.push("-noanalysis".to_string());
    }
    args.push("-scriptPath".to_string());
    args.push(script_dir.display().to_string());
    args.push("-postScript".to_string());
    args.push("FathomExportAnalysis.java".to_string());
    args.push(export_dir.display().to_string());
    args.push(mode.to_string());
    if let Some(name) = target {
        args.push(name.to_string());
    }
    let timeout_secs = provider_timeout_secs(first_import);
    let outcome = run(&ProcessSpec {
        args,
        // The run's working directory sits beside the project:
        // identical to the cache dir for a native project, and
        // the (dot-free) relocation parent when relocated, so
        // the launcher never even starts inside a path shape
        // Ghidra refuses.
        cwd: Some(
            project_dir
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| project_dir.clone()),
        ),
        env: Vec::new(),
        output_cap: OUTPUT_BYTES_MAX,
        program: headless.display().to_string(),
        timeout: std::time::Duration::from_secs(timeout_secs),
    })?;
    let produced = export_dir.join("export.json");
    if outcome.timed_out {
        let settled = finish_timed_out_run(
            &cache_dir,
            &project_dir,
            &export_file,
            &produced,
            subject,
            timeout_secs,
        );
        if settled.is_ok() {
            retain_canonical(&export_file, &retained_file);
        }
        return settled;
    }
    if !produced.exists() {
        let stdout_text = String::from_utf8_lossy(&outcome.stdout);
        let stderr_text = String::from_utf8_lossy(&outcome.stderr);
        let excerpt: String = stdout_text
            .lines()
            .rev()
            .take(3)
            .collect::<Vec<_>>()
            .join(" | ");
        let excerpt = if excerpt.is_empty() {
            stderr_text
                .lines()
                .rev()
                .take(3)
                .collect::<Vec<_>>()
                .join(" | ")
        } else {
            excerpt
        };
        return Err(FathomError::new(
            ErrorCode::ExecutionFailure,
            format!(
                "Ghidra run produced no export (exit {:?}); stderr tail: {excerpt}",
                outcome.exit_code
            ),
        ));
    }
    let bytes = fs::read(&produced).map_err(|e| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot read export: {e}"),
        )
    })?;
    if bytes.len() > OUTPUT_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            "Ghidra export exceeds the output bound",
        ));
    }
    fs::write(&export_file, &bytes).ok();
    fs::write(&retained_file, &bytes).ok();
    parse_export(&bytes)
}

/// Best-effort retention of a produced export under its
/// canonical name (CORE-F1), mirroring the cache write's own
/// best-effort discipline: the export document is the run's
/// success signal, never the retention copy.
fn retain_canonical(export_file: &Path, retained_file: &Path) {
    if export_file != retained_file {
        fs::copy(export_file, retained_file).ok();
    }
}

/// Settle a run the provider bound killed (SPEC §7: the failure is
/// a `provider_timeout`, not an execution failure). If the export
/// script nevertheless completed and its document parses, the
/// evidence is real and is kept. Otherwise the per-subject cache —
/// including any half-imported project — is discarded, so a later
/// call retries a clean import instead of silently reusing a
/// partial program under `-process -noanalysis`.
fn finish_timed_out_run(
    cache_dir: &Path,
    project_dir: &Path,
    export_file: &Path,
    produced: &Path,
    subject: &Path,
    timeout_secs: u64,
) -> Result<Export, FathomError> {
    if let Ok(bytes) = fs::read(produced)
        && let Ok(export) = parse_export(&bytes)
    {
        fs::write(export_file, &bytes).ok();
        return Ok(export);
    }
    // Best-effort cleanup: a removal failure leaves a stale cache
    // dir that the next import attempt reports as its own error;
    // the timeout is the failure being returned either way. A
    // relocated project lives outside the cache dir, so it is
    // discarded explicitly — the same clean-import guarantee.
    fs::remove_dir_all(cache_dir).ok();
    if !project_dir.starts_with(cache_dir) {
        fs::remove_dir_all(project_dir).ok();
    }
    Err(FathomError::new(
        ErrorCode::ProviderTimeout,
        format!(
            "Ghidra analysis exceeded the {timeout_secs}s provider bound; \
             the partial project was discarded, so a retry starts from a clean import"
        ),
    )
    .with_target(subject.display().to_string())
    .with_remediation("Retry the call; a completed first import is cached for later calls."))
}

fn read_export(path: &Path) -> Result<Export, FathomError> {
    let bytes = fs::read(path).map_err(|e| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot read cached export: {e}"),
        )
    })?;
    parse_export(&bytes)
}

/// Lowercase hex of a query's UTF-8 bytes. The read-core modes
/// receive their query this way so no query can begin with '-'
/// and be parsed by analyzeHeadless as one of its own options.
pub fn hex_query(query: &str) -> String {
    let mut out = String::with_capacity(query.len() * 2);
    for byte in query.as_bytes() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub(crate) fn parse_export(bytes: &[u8]) -> Result<Export, FathomError> {
    serde_json::from_slice(bytes).map_err(|e| {
        FathomError::new(
            ErrorCode::EvidenceIntegrityMismatch,
            format!("Ghidra export is not the expected JSON document: {e}"),
        )
    })
}

/// The export document (SPEC §9.1). Optional fields are mode- and
/// truncation-dependent; serde defaults keep parsing total.
#[derive(Debug, Deserialize)]
pub struct Export {
    #[serde(default)]
    pub addresses: Option<Vec<AddressFacts>>,
    #[serde(default)]
    pub byte_search: Option<ByteSearch>,
    #[serde(default)]
    pub callees: Option<Vec<String>>,
    #[serde(default)]
    pub callers: Option<Vec<String>>,
    #[serde(default)]
    pub callgraph: Option<CallGraph>,
    #[serde(default)]
    pub data_strings: Vec<StringInfo>,
    #[serde(default)]
    pub data_strings_scan_capped: bool,
    #[serde(default)]
    pub data_strings_total: usize,
    #[serde(default)]
    pub data_strings_truncated: bool,
    #[serde(default)]
    pub decompile: Option<Decompile>,
    #[serde(default)]
    pub decompiles: Option<Vec<DecompileRow>>,
    #[serde(default)]
    pub detail: Option<Detail>,
    #[serde(default)]
    pub disassembly: Option<Disassembly>,
    #[serde(default)]
    pub function: Option<FunctionInfo>,
    #[serde(default)]
    pub function_candidates: Vec<String>,
    #[serde(default)]
    pub function_found: Option<bool>,
    #[serde(default)]
    pub function_match: Option<String>,
    #[serde(default)]
    pub function_target: Option<String>,
    #[serde(default)]
    pub functions: Vec<FunctionInfo>,
    #[serde(default)]
    pub functions_total: usize,
    #[serde(default)]
    pub functions_truncated: bool,
    #[serde(default)]
    pub instruction_search: Option<InstructionSearch>,
    #[serde(default)]
    pub listing: Vec<ListingRow>,
    #[serde(default)]
    pub listing_truncated: bool,
    #[serde(default)]
    pub memory_blocks: Vec<MemoryBlock>,
    #[serde(default)]
    pub mode: Option<String>,
    pub program: ProgramInfo,
    #[serde(default)]
    pub program_facts: Option<ProgramFacts>,
    #[serde(default)]
    pub transfer: Option<TransferFacts>,
    #[serde(default)]
    pub query_error: Option<String>,
    #[serde(default)]
    pub references_to: Vec<RefInfo>,
    #[serde(default)]
    pub strings: Vec<StringInfo>,
    #[serde(default)]
    pub strings_total: usize,
    #[serde(default)]
    pub strings_truncated: bool,
    #[serde(default)]
    pub symbols: Vec<SymbolInfo>,
    #[serde(default)]
    pub symbols_total: usize,
    #[serde(default)]
    pub symbols_truncated: bool,
    #[serde(default)]
    pub types: Option<Types>,
}

#[derive(Debug, Deserialize)]
pub struct Decompile {
    pub bytes: usize,
    pub c: String,
    pub truncated: bool,
}

#[derive(Debug, Deserialize)]
pub struct FunctionInfo {
    pub address: String,
    pub body_size: u64,
    pub calling_convention: String,
    pub classification: String,
    pub name: String,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
pub struct ListingRow {
    pub address: String,
    pub text: String,
}

#[derive(Debug, Deserialize)]
pub struct MemoryBlock {
    pub end: String,
    pub execute: bool,
    pub initialized: bool,
    pub name: String,
    pub read: bool,
    pub size: u64,
    pub start: String,
    pub write: bool,
}

#[derive(Debug, Deserialize)]
pub struct ProgramInfo {
    pub address_size: String,
    pub compiler_spec: String,
    pub executable_format: String,
    pub image_base: String,
    pub language_id: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct RefInfo {
    pub from: String,
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Deserialize)]
pub struct StringInfo {
    pub address: String,
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct SymbolInfo {
    pub address: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub source: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = br#"{
        "program": {"name": "true", "language_id": "x86:LE:64:default",
            "compiler_spec": "gcc", "address_size": "64",
            "image_base": "000000", "executable_format": "ELF"},
        "memory_blocks": [{"name": ".text", "start": "1000", "end": "1fff",
            "size": 4096, "read": true, "write": false, "execute": true,
            "initialized": true}],
        "functions": [{"address": "1010", "name": "main",
            "signature": "undefined main()", "body_size": 42,
            "classification": "defined", "calling_convention": "__fastcall"}],
        "functions_total": 1, "functions_truncated": false,
        "strings": [{"address": "2000", "value": "hello"}],
        "strings_total": 1, "strings_truncated": false,
        "symbols": [{"address": "1010", "name": "main", "type": "Function",
            "source": "DEFAULT"}],
        "symbols_total": 1, "symbols_truncated": false
    }"#;

    #[test]
    fn adversarial_malformed_export_rejected() {
        assert!(parse_export(b"{\"program\":").is_err());
        assert!(parse_export(b"[]").is_err());
    }

    #[test]
    fn validation_overview_export_parses() {
        let export = parse_export(SAMPLE).unwrap();
        assert_eq!(export.program.name, "true");
        assert_eq!(export.functions.len(), 1);
        assert_eq!(export.functions[0].classification, "defined");
        assert_eq!(export.symbols[0].kind, "Function");
        assert_eq!(export.memory_blocks[0].size, 4096);
    }

    #[test]
    fn validation_export_retains_beyond_the_listing_bound() {
        // Regression (D8): search_inventory matches over the
        // retained export, so parsing must keep rows beyond the
        // 5,000-row listing bound the provider returns — the
        // corpus Go marker sits past row 5,000 of 15,491.
        let mut rows = String::new();
        for index in 0..6_000 {
            if index > 0 {
                rows.push(',');
            }
            rows.push_str(&format!(
                "{{\"address\": \"{index:06x}\", \"value\": \"value-{index}\"}}"
            ));
        }
        let doc = format!(
            "{{\"data_strings\": [{rows}], \"data_strings_total\": 6000, \
             \"data_strings_truncated\": false, \"data_strings_scan_capped\": false, \
             \"program\": {{\"address_size\": \"64\", \"compiler_spec\": \"gcc\", \
             \"executable_format\": \"ELF\", \"image_base\": \"00400000\", \
             \"language_id\": \"x86:LE:64:default\", \"name\": \"big\"}}}}"
        );
        let export = parse_export(doc.as_bytes()).expect("export parses");
        assert_eq!(export.data_strings.len(), 6_000);
        assert_eq!(export.data_strings[5_999].value, "value-5999");
    }

    #[test]
    fn validation_export_parses_data_strings_and_match_metadata() {
        let doc = r#"{
            "data_strings": [{"address": "00402000", "value": "FATHOM-CORPUS-MARKER"}],
            "data_strings_scan_capped": true,
            "data_strings_total": 9,
            "data_strings_truncated": false,
            "function_candidates": ["a::target", "b::target"],
            "function_found": false,
            "function_match": "none",
            "program": {
                "address_size": "64",
                "compiler_spec": "gcc",
                "executable_format": "ELF",
                "image_base": "00400000",
                "language_id": "x86:LE:64:default",
                "name": "sample"
            }
        }"#;
        let export = parse_export(doc.as_bytes()).expect("export parses");
        assert_eq!(export.data_strings.len(), 1);
        assert_eq!(export.data_strings_total, 9);
        assert!(export.data_strings_scan_capped);
        assert_eq!(export.function_candidates.len(), 2);
        assert_eq!(export.function_match.as_deref(), Some("none"));
    }

    /// A scratch per-test directory tree: cache dir, the cached
    /// export path inside it, and the produced export inside an
    /// out dir, mirroring the layout `run_export` builds.
    struct ScratchRun {
        cache_dir: std::path::PathBuf,
        export_file: std::path::PathBuf,
        produced: std::path::PathBuf,
    }

    fn scratch_run(tag: &str) -> ScratchRun {
        let root =
            std::env::temp_dir().join(format!("fathom-engine-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let cache_dir = root.join("cache");
        let out_dir = cache_dir.join("out-overview");
        fs::create_dir_all(&out_dir).unwrap();
        ScratchRun {
            export_file: cache_dir.join("export-overview.json"),
            produced: out_dir.join("export.json"),
            cache_dir,
        }
    }

    #[test]
    fn adversarial_timed_out_run_discards_partial_cache() {
        // A half-written export from a killed run must not be
        // trusted, and the poisoned cache must go with it.
        let run = scratch_run("partial");
        fs::write(&run.produced, b"{\"program\":").unwrap();
        let error = finish_timed_out_run(
            &run.cache_dir,
            &run.cache_dir.join("project"),
            &run.export_file,
            &run.produced,
            Path::new("/targets/sample"),
            GHIDRA_TIMEOUT_SECS,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::ProviderTimeout);
        assert!(!run.cache_dir.exists());
    }

    #[test]
    fn adversarial_dotdot_element_is_flagged() {
        let path = Path::new("/home/user/state/../project");
        assert_eq!(ghidra_unusable_path_element(path).as_deref(), Some(".."));
    }

    #[test]
    fn adversarial_dot_element_positions_are_flagged() {
        // The offending element may sit anywhere in the path: the
        // project directory itself, or an early element like the
        // estate's ~/.GH repo home.
        let leaf = Path::new("/home/user/state/ghidra/abc/.project");
        assert_eq!(
            ghidra_unusable_path_element(leaf).as_deref(),
            Some(".project")
        );
        let early = Path::new("/home/user/.GH/Qompass/fathom/project");
        assert_eq!(ghidra_unusable_path_element(early).as_deref(), Some(".GH"));
    }

    #[test]
    fn adversarial_xdg_default_state_path_is_flagged() {
        // The shipped default: $HOME/.local/state/fathom — the
        // exact configuration that silently killed the provider
        // before this check existed.
        let path = Path::new("/home/user/.local/state/fathom/ghidra/abc/project");
        assert_eq!(
            ghidra_unusable_path_element(path).as_deref(),
            Some(".local")
        );
    }

    #[test]
    fn validation_clean_project_path_has_no_unusable_element() {
        for path in [
            "/",
            "/tmp/fathom/state/ghidra/abc/project",
            "/home/user/fathom-state/ghidra/abc/project",
            "state/ghidra/abc/project",
        ] {
            assert_eq!(
                ghidra_unusable_path_element(Path::new(path)),
                None,
                "{path}"
            );
        }
    }

    fn config_at(state_dir: &str, ghidra_project_dir: Option<&str>) -> Config {
        let mut config =
            Config::from_file_form(fathom_core::config::ConfigFile::default()).unwrap();
        config.state_dir = PathBuf::from(state_dir);
        config.ghidra_project_dir = ghidra_project_dir.map(PathBuf::from);
        config
    }

    const SHA32: &str = "3c49379a2283f6009eb33bd57b8c13f0";

    #[test]
    fn validation_project_dir_stays_native_on_dotfree_state() {
        // Existing dot-free usage is byte-for-byte the historical
        // layout: project inside the subject's cache dir.
        let config = config_at("/tmp/fathom-state", None);
        let dir = project_dir_for(&config, SHA32).unwrap();
        assert_eq!(
            dir,
            PathBuf::from(format!("/tmp/fathom-state/ghidra/{SHA32}/project"))
        );
    }

    #[test]
    fn validation_project_dir_relocates_from_xdg_default_state() {
        // The defect of record: the XDG default state dir always
        // carries `.local`, so the project relocates under the
        // configured root while the cache dir stays put.
        let config = config_at(
            "/home/user/.local/state/fathom",
            Some("/home/user/fathom-ghidra-projects"),
        );
        let dir = project_dir_for(&config, SHA32).unwrap();
        assert_eq!(
            dir,
            PathBuf::from(format!("/home/user/fathom-ghidra-projects/{SHA32}/project"))
        );
        assert_eq!(
            cache_dir_for(&config, SHA32),
            PathBuf::from(format!("/home/user/.local/state/fathom/ghidra/{SHA32}"))
        );
    }

    #[test]
    fn validation_project_dir_relocates_from_seat_state() {
        // The estate seat case: ~/.local/share/pax/<seat> state.
        let config = config_at(
            "/home/user/.local/share/pax/seat/state",
            Some("/home/user/fathom-ghidra-projects"),
        );
        let dir = project_dir_for(&config, SHA32).unwrap();
        assert_eq!(
            dir,
            PathBuf::from(format!("/home/user/fathom-ghidra-projects/{SHA32}/project"))
        );
    }

    #[test]
    fn adversarial_project_dir_refuses_dotted_relocation_root() {
        // A relocation root that is itself dotted must be refused
        // by name, never handed to a launch Ghidra would abort.
        let config = config_at(
            "/home/user/.local/state/fathom",
            Some("/home/user/.hidden/projects"),
        );
        let error = project_dir_for(&config, SHA32).unwrap_err();
        assert_eq!(error.code, ErrorCode::ConfigurationInvalid);
    }

    #[test]
    fn adversarial_timed_out_run_discards_relocated_project() {
        // A relocated project lives outside the cache dir; the
        // timeout discard must take it too, or a retry would
        // silently reuse a half-imported program.
        let run = scratch_run("relocated");
        let project_dir = run
            .cache_dir
            .parent()
            .unwrap()
            .join("relocated")
            .join("project");
        fs::create_dir_all(&project_dir).unwrap();
        fs::write(&run.produced, b"{\"program\":").unwrap();
        let error = finish_timed_out_run(
            &run.cache_dir,
            &project_dir,
            &run.export_file,
            &run.produced,
            Path::new("/targets/sample"),
            GHIDRA_TIMEOUT_SECS,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::ProviderTimeout);
        assert!(!run.cache_dir.exists());
        assert!(!project_dir.exists());
    }

    #[test]
    fn validation_dot_inside_a_name_is_fine() {
        // Only a LEADING dot offends; names merely containing one
        // are ordinary elements Ghidra accepts.
        let path = Path::new("/home/user/fathom.state/ghidra/x.y/project");
        assert_eq!(ghidra_unusable_path_element(path), None);
    }

    #[test]
    fn validation_timed_out_run_keeps_completed_export() {
        // The script finished inside the deadline's race window:
        // its document parses, so the evidence is kept and cached.
        let run = scratch_run("complete");
        fs::write(&run.produced, SAMPLE).unwrap();
        let export = finish_timed_out_run(
            &run.cache_dir,
            &run.cache_dir.join("project"),
            &run.export_file,
            &run.produced,
            Path::new("/targets/sample"),
            GHIDRA_TIMEOUT_SECS,
        )
        .unwrap();
        assert_eq!(export.program.name, "true");
        assert_eq!(fs::read(&run.export_file).unwrap(), SAMPLE);
        let _ = fs::remove_dir_all(run.cache_dir.parent().unwrap());
    }

    #[test]
    fn adversarial_first_import_bound_strictly_exceeds_repeat_bound() {
        // The D2 failure mode: a first import handed the repeat
        // bound is killed mid-analysis (330 s against a measured
        // 1128 s first import). The split is only a fix while the
        // first-import bound stays strictly above the repeat one.
        assert!(provider_timeout_secs(true) > provider_timeout_secs(false));
    }

    #[test]
    fn adversarial_timed_out_run_names_the_applied_bound() {
        // The error must report the bound that actually killed
        // the run: a first import that dies at the first-import
        // bound must not claim the 330 s repeat bound did it.
        let run = scratch_run("bound-name");
        fs::write(&run.produced, b"{\"program\":").unwrap();
        let error = finish_timed_out_run(
            &run.cache_dir,
            &run.cache_dir.join("project"),
            &run.export_file,
            &run.produced,
            Path::new("/targets/sample"),
            GHIDRA_FIRST_IMPORT_TIMEOUT_SECS,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::ProviderTimeout);
        assert!(
            error
                .message
                .contains(&format!("{GHIDRA_FIRST_IMPORT_TIMEOUT_SECS}s")),
            "message names the applied bound: {}",
            error.message
        );
    }

    #[test]
    fn validation_provider_timeout_first_import() {
        assert_eq!(
            provider_timeout_secs(true),
            GHIDRA_FIRST_IMPORT_TIMEOUT_SECS
        );
        assert_eq!(GHIDRA_FIRST_IMPORT_TIMEOUT_SECS, 1_800);
    }

    #[test]
    fn validation_provider_timeout_repeat_run() {
        assert_eq!(provider_timeout_secs(false), GHIDRA_TIMEOUT_SECS);
        assert_eq!(GHIDRA_TIMEOUT_SECS, 330);
    }
}
