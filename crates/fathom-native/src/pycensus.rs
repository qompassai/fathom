//! `census_python_app` (SPEC §9.x): a census of a Python
//! application *tree* — the directory-level companion to
//! `inspect_python_artifact`, which reads one artifact at a
//! time.
//!
//! Facts: every `.pyc` in the tree with its interpreter
//! version identified from the header magic (release magics
//! measured on estate interpreters first, the shared range
//! table second), PEP 552 header facts, `__pycache__` tag,
//! source pairing, and — where the shared reader knows the
//! layout — the module's code-object count; every `.py`
//! source with its imports, from which the in-tree module
//! graph and the external-dependency census are built;
//! package layout (packages, top-level modules);
//! distribution metadata (`*.dist-info` / `*.egg-info`
//! METADATA and entry_points.txt, `pyproject.toml`
//! [project] facts); entry points; and web-framework route
//! literals (Flask/FastAPI-style decorators, Django
//! path/re_path/url), which the combined-app census joins
//! against the frontend's URL strings.
//!
//! Honesty contract: nothing is executed — `setup.py` is
//! inventoried, never run or parsed; the import and route
//! scans are lexical line scans and say so; bytecode
//! *instructions* are not decoded (the shared reader's
//! named NOT-IMPLEMENTED wall), so `.pyc` decompilation is
//! a follow-on rung, not part of this census.

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::limits::FILE_COUNT_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::python::{parse_pyc, parse_pyc_header, pyc_version};

/// Per-file read bound for sources and bytecode.
const READ_BYTES_MAX: u64 = 16_777_216;
/// Directory walk depth bound.
const WALK_DEPTH_MAX: usize = 32;

/// The facts of one Python-tree census, with its unknowns.
pub struct PythonCensus {
    /// The census facts object (the `facts` of the finding).
    pub facts: Value,
    /// (aspect, reason) pairs for the envelope's unknowns.
    pub unknowns: Vec<(String, String)>,
}

/// Identify the interpreter version for a `.pyc` magic.
/// Release magics measured firsthand on estate interpreters
/// (CPython 3.12.16 → 3531, 3.13.18 → 3571, 3.14.10 → 3627)
/// win over the shared range table: 3627 falls inside the
/// table's 3.13 range, which would misname every 3.14
/// artifact. Returns (version, basis).
pub fn identify_pyc_version(magic: u16) -> Option<(String, &'static str)> {
    match magic {
        3531 => Some(("3.12".to_string(), "measured-release-magic")),
        3571 => Some(("3.13".to_string(), "measured-release-magic")),
        3627 => Some(("3.14".to_string(), "measured-release-magic")),
        _ => pyc_version(magic).map(|(version, _)| (version.to_string(), "range-table")),
    }
}

/// Collect every file under `dir`, sorted, bounded; the
/// census records the tree as laid out (no symlink chasing,
/// `.git` internals skipped).
fn collect_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<(), FathomError> {
    if depth > WALK_DEPTH_MAX || out.len() >= FILE_COUNT_MAX {
        return Ok(());
    }
    let read = fs::read_dir(dir).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot list {}: {e}", dir.display()),
        )
    })?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in read {
        let entry = entry.map_err(|e| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot read entry: {e}"),
            )
        })?;
        children.push(entry.path());
    }
    children.sort();
    for child in children {
        if child.file_name().is_some_and(|n| n == ".git") {
            continue;
        }
        match fs::symlink_metadata(&child).map(|m| m.file_type()).ok() {
            Some(ft) if ft.is_dir() => collect_files(&child, depth + 1, out)?,
            Some(ft) if ft.is_symlink() => {}
            Some(_) => out.push(child),
            None => {}
        }
    }
    Ok(())
}

fn relative_string(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

fn read_bounded(path: &Path, bound: u64) -> Option<Vec<u8>> {
    let metadata = fs::metadata(path).ok()?;
    if metadata.len() > bound {
        return None;
    }
    fs::read(path).ok()
}

/// The `__pycache__` interpreter tag of a `.pyc` filename:
/// `mod.cpython-312.pyc` → `cpython-312`;
/// `mod.cpython-312.opt-1.pyc` → `cpython-312` with the
/// optimization level reported separately.
fn cache_tag(file_name: &str) -> (Option<String>, Option<String>) {
    let stem = file_name.strip_suffix(".pyc").unwrap_or(file_name);
    let parts: Vec<&str> = stem.split('.').collect();
    if parts.len() < 2 {
        return (None, None);
    }
    let tag = parts[parts.len() - 1];
    if tag.starts_with("opt-") && parts.len() >= 3 {
        (
            Some(parts[parts.len() - 2].to_string()),
            Some(tag.to_string()),
        )
    } else if tag.contains('-') {
        (Some(tag.to_string()), None)
    } else {
        (None, None)
    }
}

/// The dotted module name for a `.py` path inside the tree.
fn module_name_for(root: &Path, file: &Path) -> Option<String> {
    let relative = file.strip_prefix(root).ok()?;
    let mut parts: Vec<String> = Vec::new();
    for component in relative.parent()?.components() {
        parts.push(component.as_os_str().to_string_lossy().into_owned());
    }
    let stem = relative.file_stem()?.to_string_lossy().into_owned();
    if stem != "__init__" {
        parts.push(stem);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

/// One import statement found by the line scan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ImportRow {
    module: String,
    level: usize,
    kind: String,
}

/// Scan a Python source's imports lexically, line by line.
/// Only lines whose first token is `import` or `from` are
/// read; a statement inside a string or comment can still
/// be miscounted — the census names this a lexical scan.
fn scan_imports(source: &str) -> Vec<ImportRow> {
    let mut out = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("import ") {
            for part in rest.split(',') {
                let module = part
                    .trim()
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('\\');
                if is_dotted_name(module) {
                    out.push(ImportRow {
                        module: module.to_string(),
                        level: 0,
                        kind: "import".to_string(),
                    });
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("from ") {
            let rest = rest.trim_start();
            let mut level = 0usize;
            let mut rest = rest;
            while let Some(stripped) = rest.strip_prefix('.') {
                level += 1;
                rest = stripped;
            }
            let module_token = rest.split_whitespace().next().unwrap_or("");
            // `from . import name`: the module part is
            // empty and the first token is the keyword.
            let module = if level > 0 && module_token == "import" {
                ""
            } else {
                module_token
            };
            if module == "__future__" {
                out.push(ImportRow {
                    module: module.to_string(),
                    level,
                    kind: "future".to_string(),
                });
            } else if is_dotted_name(module) || level > 0 {
                out.push(ImportRow {
                    module: module.to_string(),
                    level,
                    kind: "from".to_string(),
                });
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn is_dotted_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        && !value.starts_with('.')
        && !value.ends_with('.')
}

/// One web-framework route literal found by the line scan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RouteRow {
    path: String,
    method: Option<String>,
    framework: String,
}

/// Extract the first string literal in `text`, if any.
fn first_string_literal(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            // Skip triple-quoted forms by treating the first
            // quote as the opener; route literals are short.
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == quote {
                    return Some(text[start..j].to_string());
                }
                j += 1;
            }
            return None;
        }
        i += 1;
    }
    None
}

/// Scan a Python source for route declarations: decorator
/// routes (`@app.route`, `@router.get`, ...) and Django
/// `path(` / `re_path(` / `url(` calls. Lexical, literal
/// first arguments only — a route built from a variable is
/// not a fact here.
fn scan_routes(source: &str) -> Vec<RouteRow> {
    const METHODS: [&str; 8] = [
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "head",
        "options",
        "websocket",
    ];
    let mut out = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('@') {
            if let Some(paren) = trimmed.find(".route(") {
                if let Some(path) = first_string_literal(&trimmed[paren..]) {
                    out.push(RouteRow {
                        path,
                        method: None,
                        framework: "flask".to_string(),
                    });
                }
                continue;
            }
            for method in METHODS {
                let needle = format!(".{method}(");
                if let Some(paren) = trimmed.find(&needle) {
                    if let Some(path) = first_string_literal(&trimmed[paren..]) {
                        out.push(RouteRow {
                            path,
                            method: Some(method.to_uppercase()),
                            framework: "fastapi".to_string(),
                        });
                    }
                    break;
                }
            }
        } else {
            for needle in ["path(", "re_path(", "url("] {
                if let Some(paren) = trimmed.find(needle) {
                    // The call must start the statement or
                    // follow a list comma / equals in a
                    // urlpatterns-style assignment.
                    let before = &trimmed[..paren];
                    if before.is_empty()
                        || before.ends_with('=')
                        || before.ends_with(',')
                        || before.ends_with('[')
                    {
                        if let Some(path) = first_string_literal(&trimmed[paren..]) {
                            out.push(RouteRow {
                                path,
                                method: None,
                                framework: "django".to_string(),
                            });
                        }
                    }
                    break;
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Count code objects in a parsed `.pyc` module tree.
fn count_code_objects(code: &crate::python::CodeInfo) -> usize {
    1 + code.nested.iter().map(count_code_objects).sum::<usize>()
}

/// Parse an RFC822-lite metadata document (METADATA /
/// PKG-INFO) for its Name and Version.
fn parse_name_version(text: &str) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut version = None;
    for line in text.lines() {
        if line.is_empty() {
            break; // end of the header block
        }
        if let Some(value) = line.strip_prefix("Name: ") {
            name = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("Version: ") {
            version = Some(value.trim().to_string());
        }
    }
    (name, version)
}

/// Parse an entry_points.txt: (section, name, target) rows
/// for the script sections.
fn parse_entry_points(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut section = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].to_string();
            continue;
        }
        if (section == "console_scripts" || section == "gui_scripts")
            && let Some((name, target)) = trimmed.split_once('=')
        {
            out.push((
                section.clone(),
                name.trim().to_string(),
                target.trim().to_string(),
            ));
        }
    }
    out
}

/// The [project] facts of a pyproject.toml: name, version,
/// and script names, read with a table-tracking line scan
/// (a TOML-lite read of exactly these keys, named as such).
fn parse_pyproject(text: &str) -> (Option<String>, Option<String>, Vec<(String, String)>) {
    let mut name = None;
    let mut version = None;
    let mut scripts = Vec::new();
    let mut table = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            table = trimmed.trim_matches(['[', ']']).trim().to_string();
            continue;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            let key = key.trim().trim_matches('"');
            let value = value.trim().trim_matches('"').to_string();
            match table.as_str() {
                "project" if key == "name" => name = Some(value),
                "project" if key == "version" => version = Some(value),
                "project.scripts" => scripts.push(("console_scripts".to_string(), key.to_string())),
                "project.gui-scripts" => scripts.push(("gui_scripts".to_string(), key.to_string())),
                _ => {}
            }
        }
    }
    (name, version, scripts)
}

/// Census one Python application tree.
pub fn census_python_tree(root: &Path) -> Result<PythonCensus, FathomError> {
    let mut unknowns: Vec<(String, String)> = Vec::new();
    let mut files = Vec::new();
    collect_files(root, 0, &mut files)?;
    files.sort();
    let file_set: BTreeSet<PathBuf> = files.iter().cloned().collect();

    let mut py_files: Vec<PathBuf> = Vec::new();
    let mut pyc_files: Vec<PathBuf> = Vec::new();
    let mut other_count = 0usize;
    for file in &files {
        match file.extension().and_then(|e| e.to_str()) {
            Some("py") => py_files.push(file.clone()),
            Some("pyc") => pyc_files.push(file.clone()),
            _ => other_count += 1,
        }
    }

    // -- .pyc inventory ------------------------------------------
    let mut pyc_rows = Vec::new();
    let mut by_version: BTreeMap<String, usize> = BTreeMap::new();
    let mut unknown_magic: Vec<String> = Vec::new();
    for file in &pyc_files {
        let relative = relative_string(root, file);
        let bytes = fs::metadata(file).map(|m| m.len()).unwrap_or(0);
        let file_name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (tag, opt) = cache_tag(&file_name);
        let mut row = json!({
            "path": relative,
            "bytes": bytes,
            "cache_tag": tag,
            "cache_opt": opt,
        });
        // The sibling source: beside the .pyc, or — for a
        // __pycache__ layout — in the parent directory with
        // the cache tag stripped.
        let stem = file_name.trim_end_matches(".pyc");
        let base_name = stem.split('.').next().unwrap_or(stem);
        let sibling = file
            .parent()
            .map(|p| p.join(format!("{base_name}.py")))
            .is_some_and(|p| file_set.contains(&p))
            || file
                .parent()
                .and_then(|p| p.parent())
                .map(|p| p.join(format!("{base_name}.py")))
                .is_some_and(|p| file_set.contains(&p));
        row["source_sibling"] = json!(sibling);
        match read_bounded(file, READ_BYTES_MAX) {
            Some(content) => {
                row["sha256"] = json!(sha256_hex(&content));
                if content.len() >= 4 && content[2] == 0x0d && content[3] == 0x0a {
                    let magic = u16::from_le_bytes([content[0], content[1]]);
                    row["magic"] = json!(magic);
                    match identify_pyc_version(magic) {
                        Some((version, basis)) => {
                            *by_version.entry(version.clone()).or_insert(0) += 1;
                            row["version"] = json!(version);
                            row["version_basis"] = json!(basis);
                        }
                        None => {
                            row["version"] = Value::Null;
                            unknown_magic.push(relative.clone());
                        }
                    }
                    if let Ok(header) = parse_pyc_header(&content) {
                        row["header"] = json!({
                            "flags": header.flags,
                            "hash_based": header.hash_based,
                            "hash_check_source": header.hash_check_source,
                            "timestamp": header.timestamp,
                            "source_size": header.source_size,
                        });
                    }
                    match parse_pyc(&content) {
                        Ok(module) => {
                            row["module_name"] = json!(module.root.name);
                            row["code_objects"] = json!(count_code_objects(&module.root));
                        }
                        Err(error) => {
                            row["parse_error"] = json!(error.message);
                        }
                    }
                } else {
                    row["magic"] = Value::Null;
                    unknown_magic.push(relative.clone());
                }
            }
            None => {
                unknowns.push((
                    format!("pyc {relative}"),
                    "file exceeds the read bound or is unreadable; inventoried by size only"
                        .to_string(),
                ));
            }
        }
        pyc_rows.push(row);
    }
    if !unknown_magic.is_empty() {
        unknowns.push((
            "pyc interpreter versions".to_string(),
            format!(
                "{} .pyc file(s) carry a magic in no known table ({}); version not identified, \
                 never guessed",
                unknown_magic.len(),
                unknown_magic.join(", ")
            ),
        ));
    }

    // -- .py sources: imports, routes, module graph ----------------
    let mut module_rows = Vec::new();
    let mut module_names: BTreeMap<String, String> = BTreeMap::new(); // dotted → relative path
    let mut all_routes: Vec<Value> = Vec::new();
    let mut internal_edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut external: BTreeMap<String, usize> = BTreeMap::new();
    let mut main_modules: Vec<String> = Vec::new();
    let mut manage_py = false;

    struct ModuleScan {
        dotted: String,
        relative: String,
        imports: Vec<ImportRow>,
    }
    let mut scans: Vec<ModuleScan> = Vec::new();
    for file in &py_files {
        let relative = relative_string(root, file);
        let file_name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if file_name == "manage.py" {
            manage_py = true;
        }
        let dotted = module_name_for(root, file);
        if let Some(dotted) = &dotted {
            module_names.insert(dotted.clone(), relative.clone());
            if file_name == "__main__.py" {
                main_modules.push(dotted.clone());
            }
        }
        let bytes = fs::metadata(file).map(|m| m.len()).unwrap_or(0);
        let mut row = json!({
            "path": relative,
            "module": dotted,
            "bytes": bytes,
        });
        match read_bounded(file, READ_BYTES_MAX) {
            Some(content) => {
                row["sha256"] = json!(sha256_hex(&content));
                let source = String::from_utf8_lossy(&content);
                let imports = scan_imports(&source);
                let routes = scan_routes(&source);
                row["imports"] = json!(
                    imports
                        .iter()
                        .map(|i| json!({"module": i.module, "level": i.level, "kind": i.kind}))
                        .collect::<Vec<_>>()
                );
                row["routes"] = json!(
                    routes
                        .iter()
                        .map(|r| json!({"path": r.path, "method": r.method, "framework": r.framework}))
                        .collect::<Vec<_>>()
                );
                for route in &routes {
                    all_routes.push(json!({
                        "path": route.path,
                        "method": route.method,
                        "framework": route.framework,
                        "file": relative,
                    }));
                }
                if let Some(dotted) = &dotted {
                    scans.push(ModuleScan {
                        dotted: dotted.clone(),
                        relative: relative.clone(),
                        imports,
                    });
                }
            }
            None => {
                unknowns.push((
                    format!("source {relative}"),
                    "file exceeds the read bound or is unreadable; inventoried by size only"
                        .to_string(),
                ));
            }
        }
        module_rows.push(row);
    }

    // Resolve imports into the module graph.
    for scan in &scans {
        // The importing module's package: for `a.b.c` it is
        // `a.b`; for a package's `__init__` (dotted `a.b`)
        // it is `a.b` itself.
        let is_init = scan.relative.ends_with("__init__.py");
        let package = if is_init {
            scan.dotted.clone()
        } else {
            scan.dotted
                .rsplit_once('.')
                .map(|(head, _)| head.to_string())
                .unwrap_or_default()
        };
        for import in &scan.imports {
            if import.kind == "future" {
                continue;
            }
            let target_dotted = if import.level == 0 {
                import.module.clone()
            } else {
                let mut base: Vec<&str> = if package.is_empty() {
                    Vec::new()
                } else {
                    package.split('.').collect()
                };
                let ascend = import.level - 1;
                if ascend > base.len() {
                    continue;
                }
                for _ in 0..ascend {
                    base.pop();
                }
                let mut parts: Vec<String> = base.iter().map(|s| s.to_string()).collect();
                if !import.module.is_empty() {
                    parts.push(import.module.clone());
                }
                parts.join(".")
            };
            // Longest in-tree prefix wins; otherwise the
            // top-level name is an external dependency.
            let mut candidate = target_dotted.clone();
            let mut resolved = None;
            loop {
                if module_names.contains_key(&candidate) {
                    resolved = Some(candidate.clone());
                    break;
                }
                match candidate.rsplit_once('.') {
                    Some((head, _)) => candidate = head.to_string(),
                    None => break,
                }
            }
            match resolved {
                Some(target) => {
                    if target != scan.dotted {
                        internal_edges.insert((scan.dotted.clone(), target));
                    }
                }
                None => {
                    let top = target_dotted.split('.').next().unwrap_or("").to_string();
                    if !top.is_empty() {
                        *external.entry(top).or_insert(0) += 1;
                    }
                }
            }
        }
    }

    // -- Distribution metadata and entry points ---------------------
    let mut distributions = Vec::new();
    let mut console_scripts: Vec<Value> = Vec::new();
    let mut gui_scripts: Vec<Value> = Vec::new();
    let mut setup_py: Vec<String> = Vec::new();
    let mut requirements: BTreeSet<String> = BTreeSet::new();
    for file in &files {
        let relative = relative_string(root, file);
        let file_name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parent_name = file
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if file_name == "setup.py" {
            setup_py.push(relative.clone());
        }
        if file_name.starts_with("requirements") && file_name.ends_with(".txt") {
            if let Some(content) = read_bounded(file, READ_BYTES_MAX) {
                for line in String::from_utf8_lossy(&content).lines() {
                    let line = line.split('#').next().unwrap_or("").trim();
                    let line = line.split(';').next().unwrap_or("").trim();
                    if line.is_empty() || line.starts_with('-') {
                        continue;
                    }
                    let name: String = line
                        .chars()
                        .take_while(|c| {
                            c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.'
                        })
                        .collect();
                    if !name.is_empty() {
                        requirements.insert(name);
                    }
                }
            }
        }
        if (parent_name.ends_with(".dist-info") || parent_name.ends_with(".egg-info"))
            && (file_name == "METADATA" || file_name == "PKG-INFO")
        {
            if let Some(content) = read_bounded(file, READ_BYTES_MAX) {
                let (name, version) = parse_name_version(&String::from_utf8_lossy(&content));
                distributions.push(json!({
                    "name": name,
                    "version": version,
                    "source": relative,
                }));
            }
        }
        if (parent_name.ends_with(".dist-info") || parent_name.ends_with(".egg-info"))
            && file_name == "entry_points.txt"
        {
            if let Some(content) = read_bounded(file, READ_BYTES_MAX) {
                for (section, name, target) in
                    parse_entry_points(&String::from_utf8_lossy(&content))
                {
                    let row = json!({"name": name, "target": target, "source": relative});
                    if section == "console_scripts" {
                        console_scripts.push(row);
                    } else {
                        gui_scripts.push(row);
                    }
                }
            }
        }
        if file_name == "pyproject.toml" {
            if let Some(content) = read_bounded(file, READ_BYTES_MAX) {
                let (name, version, scripts) = parse_pyproject(&String::from_utf8_lossy(&content));
                if name.is_some() || version.is_some() {
                    distributions.push(json!({
                        "name": name,
                        "version": version,
                        "source": relative,
                    }));
                }
                for (section, script_name) in scripts {
                    let row =
                        json!({"name": script_name, "target": Value::Null, "source": relative});
                    if section == "console_scripts" {
                        console_scripts.push(row);
                    } else {
                        gui_scripts.push(row);
                    }
                }
            }
        }
    }

    let facts = json!({
        "files": {
            "total": files.len(),
            "py": py_files.len(),
            "pyc": pyc_files.len(),
            "other": other_count,
        },
        "pyc": {
            "count": pyc_rows.len(),
            "by_version": by_version,
            "files": pyc_rows,
        },
        "py_modules": module_rows,
        "module_graph": {
            "internal_edges": internal_edges
                .iter()
                .map(|(from, to)| json!({"from": from, "to": to}))
                .collect::<Vec<_>>(),
            "external": external
                .iter()
                .map(|(name, references)| json!({"name": name, "references": references}))
                .collect::<Vec<_>>(),
        },
        "distributions": distributions,
        "entry_points": {
            "console_scripts": console_scripts,
            "gui_scripts": gui_scripts,
            "main_modules": main_modules,
            "manage_py": manage_py,
        },
        "routes": all_routes,
        "requirements": requirements.iter().collect::<Vec<_>>(),
        "setup_py": setup_py,
    });
    Ok(PythonCensus { facts, unknowns })
}

/// `census_python_app`: census one Python application tree.
pub fn census_python_app(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let root = if target.is_file() {
        target.parent().map(Path::to_path_buf).ok_or_else(|| {
            FathomError::new(
                ErrorCode::InvalidRequest,
                "target file has no parent directory",
            )
        })?
    } else {
        target
    };
    let census = census_python_tree(&root)?;
    let mut evidence = Evidence::new("census_python_app", "python");
    let total = census.facts["files"]["total"].as_u64().unwrap_or(0);
    evidence.add_finding(
        Finding::new("python_app_census", Confidence::Observed, census.facts)
            .with_limitation(
                "imports and routes are lexical line-scan facts: statements inside strings \
                 can be miscounted, and routes or imports built from variables are not \
                 visible to the scan",
            )
            .with_limitation(
                "setup.py is inventoried, never executed or parsed; distribution facts \
                 come from installed metadata and pyproject [project] tables",
            )
            .with_limitation(
                "bytecode instructions are not decoded (the shared reader's named \
                 NOT-IMPLEMENTED wall): .pyc decompilation is a follow-on rung",
            ),
    );
    for (aspect, reason) in census.unknowns {
        evidence.add_unknown(aspect, reason);
    }
    evidence.coverage.examined = total;
    evidence.coverage.total = total;
    evidence.coverage.exhaustive = true;
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::Config;

    // Real CPython-produced .pyc fixtures, compiled on
    // primo from this lane's own sample_app.py by the
    // interpreters named in the filenames (uv-managed
    // 3.12.16 / 3.13.18, system 3.14.10).
    const PYC_312: &[u8] =
        include_bytes!("../tests/fixtures/pyc-versions/sample_app.cpython-312.pyc");
    const PYC_313: &[u8] =
        include_bytes!("../tests/fixtures/pyc-versions/sample_app.cpython-313.pyc");
    const PYC_314: &[u8] =
        include_bytes!("../tests/fixtures/pyc-versions/sample_app.cpython-314.pyc");

    fn fixture_config(root: &Path) -> Config {
        Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap()
    }

    fn write_file(root: &Path, relative: &str, contents: &[u8]) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn build_tree(test_name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "fathom-pycensus-test-{}-{test_name}",
            std::process::id()
        ));
        let app = root.join("app");
        write_file(&app, "app/__init__.py", b"");
        write_file(
            &app,
            "app/main.py",
            b"import json\nimport requests\nfrom . import util\nfrom app.util import thing\n\napp = Flask(__name__)\n\n@app.route(\"/api/items\")\ndef items():\n    return util.thing()\n\n@app.get(\"/api/users/<int:user_id>\")\ndef user(user_id):\n    return {}\n",
        );
        write_file(&app, "app/util.py", b"def thing():\n    return 1\n");
        write_file(
            &app,
            "app/urls.py",
            b"from django.urls import path\nurlpatterns = [\n    path(\"api/items/\", views.items),\n]\n",
        );
        write_file(&app, "app/__pycache__/sample_app.cpython-312.pyc", PYC_312);
        write_file(&app, "app/__pycache__/sample_app.cpython-313.pyc", PYC_313);
        write_file(&app, "app/__pycache__/sample_app.cpython-314.pyc", PYC_314);
        write_file(
            &app,
            "demo_app-1.2.3.dist-info/METADATA",
            b"Metadata-Version: 2.1\nName: demo-app\nVersion: 1.2.3\n\n",
        );
        write_file(
            &app,
            "demo_app-1.2.3.dist-info/entry_points.txt",
            b"[console_scripts]\ndemo = app.main:main\n",
        );
        write_file(
            &app,
            "pyproject.toml",
            b"[project]\nname = \"demo-app\"\nversion = \"1.2.3\"\n\n[project.scripts]\ndemo2 = \"app.main:main\"\n",
        );
        write_file(&app, "requirements.txt", b"flask>=3\nrequests # http\n");
        root
    }

    fn run_tree(test_name: &str) -> (PathBuf, Value) {
        let root = build_tree(test_name);
        let app = root.join("app");
        let config = fixture_config(&root);
        let args = json!({"target": app.display().to_string()});
        let value = census_python_app(&Registry::new(), &config, &args).unwrap();
        (root, value)
    }

    fn census_facts(value: &Value) -> &Value {
        &value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["kind"] == "python_app_census")
            .expect("python_app_census finding")["facts"]
    }

    #[test]
    fn validation_tree_census() {
        let (root, value) = run_tree("validation");
        let facts = census_facts(&value);

        // .pyc versions across three interpreters; 3.14 is
        // identified by its measured release magic, and the
        // shared reader's layout parses all three trees.
        assert_eq!(facts["pyc"]["count"], 3);
        assert_eq!(facts["pyc"]["by_version"]["3.12"], 1);
        assert_eq!(facts["pyc"]["by_version"]["3.13"], 1);
        assert_eq!(facts["pyc"]["by_version"]["3.14"], 1);
        let pyc_files = facts["pyc"]["files"].as_array().unwrap();
        for row in pyc_files {
            assert_eq!(row["module_name"], "<module>", "row: {row}");
            assert!(row["code_objects"].as_u64().unwrap_or(0) >= 3, "row: {row}");
        }
        let row_314 = pyc_files
            .iter()
            .find(|r| r["path"].as_str().unwrap_or("").contains("cpython-314"))
            .expect("3.14 row");
        assert_eq!(row_314["version"], "3.14");
        assert_eq!(row_314["version_basis"], "measured-release-magic");
        assert_eq!(row_314["cache_tag"], "cpython-314");

        // Module graph: relative and absolute in-tree
        // imports resolve internally; the rest is external.
        let edges = facts["module_graph"]["internal_edges"].as_array().unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e["from"] == "app.main" && e["to"] == "app.util"),
            "edges: {edges:?}"
        );
        assert!(
            edges
                .iter()
                .any(|e| e["from"] == "app.main" && e["to"] == "app"),
            "edges: {edges:?}"
        );
        let external: Vec<&str> = facts["module_graph"]["external"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert!(external.contains(&"requests"), "external: {external:?}");
        assert!(external.contains(&"django"), "external: {external:?}");

        // Distributions and entry points from both metadata
        // sources.
        let distributions = facts["distributions"].as_array().unwrap();
        assert!(
            distributions
                .iter()
                .any(|d| d["name"] == "demo-app" && d["version"] == "1.2.3"),
            "distributions: {distributions:?}"
        );
        let scripts = facts["entry_points"]["console_scripts"].as_array().unwrap();
        let script_names: Vec<&str> = scripts.iter().filter_map(|s| s["name"].as_str()).collect();
        assert!(script_names.contains(&"demo"), "scripts: {script_names:?}");
        assert!(script_names.contains(&"demo2"), "scripts: {script_names:?}");

        // Routes from all three framework shapes.
        let routes = facts["routes"].as_array().unwrap();
        assert!(
            routes
                .iter()
                .any(|r| r["path"] == "/api/items" && r["framework"] == "flask"),
            "routes: {routes:?}"
        );
        assert!(
            routes
                .iter()
                .any(|r| r["path"] == "/api/users/<int:user_id>"
                    && r["framework"] == "fastapi"
                    && r["method"] == "GET"),
            "routes: {routes:?}"
        );
        assert!(
            routes
                .iter()
                .any(|r| r["path"] == "api/items/" && r["framework"] == "django"),
            "routes: {routes:?}"
        );

        let requirements = facts["requirements"].as_array().unwrap();
        assert_eq!(requirements.len(), 2);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_unknown_magic_is_named_not_guessed() {
        let root = build_tree("unknown-magic");
        let app = root.join("app");
        // Magic 0x7fff: no such CPython.
        write_file(
            &app,
            "app/__pycache__/bad.cpython-999.pyc",
            &[0xff, 0x7f, 0x0d, 0x0a, 0, 0, 0, 0],
        );
        let config = fixture_config(&root);
        let args = json!({"target": app.display().to_string()});
        let value = census_python_app(&Registry::new(), &config, &args).unwrap();
        let facts = census_facts(&value);
        let bad = facts["pyc"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"].as_str().unwrap_or("").contains("bad"))
            .expect("bad row")
            .clone();
        assert_eq!(bad["version"], Value::Null);
        let unknowns = value["unknowns"].as_array().unwrap();
        assert!(
            unknowns.iter().any(|u| u["reason"]
                .as_str()
                .unwrap_or("")
                .contains("bad.cpython-999")),
            "unknowns: {unknowns:?}"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn twin_run_is_byte_identical() {
        let (root, first) = run_tree("twin");
        let config = fixture_config(&root);
        let app = root.join("app");
        let args = json!({"target": app.display().to_string()});
        let second = census_python_app(&Registry::new(), &config, &args).unwrap();
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap()
        );
        fs::remove_dir_all(&root).ok();
    }
}
