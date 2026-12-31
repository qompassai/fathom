//! `census_js_bundle` (SPEC §9.2): a census of a *built* web
//! application — the output directory of a webpack, vite, or
//! esbuild build — as distinct from the source-oriented
//! `analyze_javascript_application`.
//!
//! Facts: the file inventory (path, bytes, SHA-256, kind);
//! entry points (HTML script references, vite and webpack
//! asset manifests, esbuild metafiles); the chunk graph
//! (manifest import edges plus statically resolved relative
//! imports between generated files); source-map pairing via
//! `sourceMappingURL` (file and inline `data:` maps alike);
//! and, per map, the recovered-source census — every original
//! source path with its embedded-content presence, byte and
//! line counts, and SHA-256. The census reports the inventory
//! of recoverable sources; returning their content remains
//! `recover_source_map_sources`' job.
//!
//! A generated file with no source map gets a structural
//! census only (size, line shape, string-literal census):
//! its original sources are not recoverable from it, and the
//! envelope says so as an unknown rather than implying
//! coverage. Nothing here executes target code; parsing is
//! the same oxc static analysis the application analyzer
//! uses.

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

use oxc_allocator::Allocator;
use oxc_ast::ast::{StringLiteral, TemplateLiteral};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::SourceType;

use crate::analyzer::analyze_source;
use crate::sourcemap::{MAP_BYTES_MAX, SourceMap, parse_source_map};

/// Per-file read bound for generated JavaScript (mirrors the
/// application analyzer's module bound).
const MODULE_BYTES_MAX: u64 = 8_388_608;
/// Per-file read bound for hashing and HTML/manifest reads.
const READ_BYTES_MAX: u64 = 16_777_216;
/// Directory walk depth bound (mirrors the analyzer's).
const WALK_DEPTH_MAX: usize = 32;
/// URL-like strings retained per bundle census.
const URL_STRINGS_MAX: usize = 1024;
/// Bundle roots the combined census will open (the combined
/// tool's bound, enforced there; kept here for the docs).
pub const BUNDLE_ROOTS_MAX: usize = 8;

const JS_EXTENSIONS: [&str; 3] = ["js", "mjs", "cjs"];

/// One reference extracted from an HTML document: a script
/// source or a preload/modulepreload link target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlReference {
    /// The reference exactly as written.
    pub reference: String,
    /// "script", "modulepreload", or "preload".
    pub kind: String,
    /// True for `<script type="module">`.
    pub is_module: bool,
}

/// Extract script and preload references from an HTML
/// document with a bounded lexical scan. This is a census
/// scan, not an HTML parse: attribute values are read from
/// double- or single-quoted attributes on `<script>` and
/// `<link>` tags, and anything the scan cannot shape is
/// simply not a reference.
pub fn extract_html_references(text: &str) -> Vec<HtmlReference> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let rest = &text[i..];
            let tag = if starts_with_ci(rest, "<script") {
                Some("script")
            } else if starts_with_ci(rest, "<link") {
                Some("link")
            } else {
                None
            };
            if let Some(tag) = tag {
                let end = rest.find('>').map(|e| i + e).unwrap_or(bytes.len());
                let tag_text = &text[i..end];
                let attrs = parse_tag_attrs(tag_text);
                if tag == "script" {
                    if let Some(src) = attrs.get("src") {
                        out.push(HtmlReference {
                            reference: src.clone(),
                            kind: "script".to_string(),
                            is_module: attrs
                                .get("type")
                                .is_some_and(|t| t.eq_ignore_ascii_case("module")),
                        });
                    }
                } else if let (Some(rel), Some(href)) = (attrs.get("rel"), attrs.get("href")) {
                    let rel_l = rel.to_ascii_lowercase();
                    if rel_l.split_whitespace().any(|t| t == "modulepreload") {
                        out.push(HtmlReference {
                            reference: href.clone(),
                            kind: "modulepreload".to_string(),
                            is_module: true,
                        });
                    } else if rel_l.split_whitespace().any(|t| t == "preload")
                        && attrs
                            .get("as")
                            .is_some_and(|a| a.eq_ignore_ascii_case("script"))
                    {
                        out.push(HtmlReference {
                            reference: href.clone(),
                            kind: "preload".to_string(),
                            is_module: false,
                        });
                    }
                }
                i = end;
            }
        }
        i += 1;
    }
    out
}

fn starts_with_ci(text: &str, prefix: &str) -> bool {
    // Compare on bytes: slicing `text` at `prefix.len()` panics when
    // a multi-byte character straddles that byte index (the scanned
    // text is arbitrary file content, e.g. an inline script holding
    // a `\u{d7}` within the prefix window after a `<`).
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Parse the attributes of one tag's text into name → value
/// (names lowercased). Values may be double-quoted,
/// single-quoted, or bare.
fn parse_tag_attrs(tag_text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let b = tag_text.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        // Attribute name: run of name characters.
        while i < b.len() && !(b[i].is_ascii_alphanumeric() || b[i] == b'-' || b[i] == b'_') {
            i += 1;
        }
        let name_start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'-' || b[i] == b'_') {
            i += 1;
        }
        if name_start == i {
            break;
        }
        let name = tag_text[name_start..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let quote = b[i];
                i += 1;
                let value_start = i;
                while i < b.len() && b[i] != quote {
                    i += 1;
                }
                out.insert(name, tag_text[value_start..i].to_string());
                i += 1;
            } else {
                let value_start = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                out.insert(name, tag_text[value_start..i].to_string());
            }
        } else {
            out.insert(name, String::new());
        }
    }
    out
}

/// The facts of one bundle census, with the unknowns it
/// raised, so the combined-app census can reuse both.
pub struct BundleCensus {
    /// The census facts object (the `facts` of the finding).
    pub facts: Value,
    /// (aspect, reason) pairs for the envelope's unknowns.
    pub unknowns: Vec<(String, String)>,
}

/// Collect every file under `dir`, sorted, with the walk
/// bounded by depth and count. Symlinked directories are
/// not followed (a census records the tree as laid out).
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
        let file_type = fs::symlink_metadata(&child).map(|m| m.file_type()).ok();
        match file_type {
            Some(ft) if ft.is_dir() => collect_files(&child, depth + 1, out)?,
            Some(ft) if ft.is_symlink() => {}
            Some(_) => out.push(child),
            None => {}
        }
    }
    Ok(())
}

/// Path of `file` relative to `root`, with `/` separators.
fn relative_string(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

fn extension_of(path: &Path) -> String {
    path.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

/// Classify one file for the inventory.
fn classify(path: &Path) -> &'static str {
    let ext = extension_of(path);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if JS_EXTENSIONS.contains(&ext.as_str()) {
        "generated_js"
    } else if ext == "map" {
        "source_map"
    } else if ext == "html" || ext == "htm" {
        "html"
    } else if ext == "css" {
        "css"
    } else if name == "manifest.json"
        || name == "asset-manifest.json"
        || name == "meta.json"
        || name == "staticfiles.json"
    {
        "asset_manifest"
    } else {
        "other"
    }
}

/// Read a file as bytes under a size bound; `None` when the
/// file exceeds the bound or cannot be read.
fn read_bounded(path: &Path, bound: u64) -> Option<Vec<u8>> {
    let metadata = fs::metadata(path).ok()?;
    if metadata.len() > bound {
        return None;
    }
    fs::read(path).ok()
}

/// Collect the string literals of one module: every string
/// literal's value, with template literals joined by `{}`
/// at each expression hole.
struct StringCollector {
    strings: Vec<String>,
}

impl<'a> Visit<'a> for StringCollector {
    fn visit_string_literal(&mut self, lit: &StringLiteral) {
        self.strings.push(lit.value.to_string());
        walk::walk_string_literal(self, lit);
    }

    fn visit_template_literal(&mut self, lit: &TemplateLiteral) {
        let mut joined = String::new();
        for (index, quasi) in lit.quasis.iter().enumerate() {
            if index > 0 {
                joined.push_str("{}");
            }
            if let Some(cooked) = &quasi.value.cooked {
                joined.push_str(cooked.as_str());
            }
        }
        self.strings.push(joined);
        walk::walk_template_literal(self, lit);
    }
}

/// The string-literal census of one generated file.
struct StringFacts {
    literals: usize,
    distinct: usize,
    url_strings: Vec<String>,
}

fn string_facts(path: &Path, source: &str) -> StringFacts {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(path).unwrap_or_default();
    let parsed = Parser::new(&allocator, source, source_type).parse();
    let mut collector = StringCollector {
        strings: Vec::new(),
    };
    collector.visit_program(&parsed.program);
    let distinct_set: BTreeSet<&str> = collector.strings.iter().map(String::as_str).collect();
    let mut url_strings: Vec<String> = collector
        .strings
        .iter()
        .filter(|s| is_url_like(s))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    url_strings.sort();
    StringFacts {
        literals: collector.strings.len(),
        distinct: distinct_set.len(),
        url_strings,
    }
}

/// A string that can name a route or an asset on the
/// server: an absolute path or an absolute URL.
fn is_url_like(value: &str) -> bool {
    (value.starts_with('/') && !value.starts_with("//") && value.len() > 1)
        || value.starts_with("http://")
        || value.starts_with("https://")
}

/// Find the `sourceMappingURL` of a generated file: the
/// last occurrence in the file, as written. Returns the raw
/// reference (a relative path or a `data:` URI).
fn source_mapping_url(source: &str) -> Option<String> {
    let marker = "sourceMappingURL=";
    let index = source.rfind(marker)? + marker.len();
    let rest = &source[index..];
    let value: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '*' && *c != '"' && *c != '\'')
        .collect();
    if value.is_empty() { None } else { Some(value) }
}

/// Decode a `data:` URI carrying a source map (base64 or
/// percent-encoded JSON) into its document text.
fn decode_data_uri(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("data:")?;
    let comma = rest.find(',')?;
    let meta = &rest[..comma];
    let data = &rest[comma + 1..];
    if !meta.contains("application/json") {
        return None;
    }
    if meta.contains("base64") {
        let bytes = base64_decode(data.as_bytes())?;
        String::from_utf8(bytes).ok()
    } else {
        Some(percent_decode(data))
    }
}

/// Standard-alphabet base64 decoding, hand-implemented;
/// whitespace is ignored, anything else foreign refuses.
fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a') as u32 + 26),
            b'0'..=b'9' => Some((byte - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &byte in input {
        if byte.is_ascii_whitespace() || byte == b'=' {
            continue;
        }
        acc = (acc << 6) | value(byte)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Percent-decode a data-URI payload (`%XX` escapes; `+`
/// is literal in data URIs, unlike form encoding).
fn percent_decode(data: &str) -> String {
    let bytes = data.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            // Read the hex pair from the byte view: slicing `data`
            // at i + 3 panics when a multi-byte character follows
            // the `%`. Non-ASCII pairs are not hex and fall through
            // to the literal copy, exactly as a failed parse did.
            let hex = &bytes[i + 1..i + 3];
            let value = std::str::from_utf8(hex)
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok());
            if let Some(value) = value {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The recovered-source census of one parsed map.
fn map_census(map: &SourceMap) -> Value {
    let mut sources = Vec::new();
    let mut with_content = 0usize;
    for (index, source) in map.sources.iter().enumerate() {
        let display = match &map.source_root {
            Some(root) if !root.is_empty() => format!("{root}{source}"),
            _ => source.clone(),
        };
        let content = map.sources_content.get(index).cloned().flatten();
        let row = match content {
            Some(text) => {
                with_content += 1;
                json!({
                    "source": display,
                    "has_content": true,
                    "bytes": text.len(),
                    "lines": text.lines().count(),
                    "sha256": sha256_hex(text.as_bytes()),
                })
            }
            None => json!({
                "source": display,
                "has_content": false,
                "bytes": Value::Null,
                "lines": Value::Null,
                "sha256": Value::Null,
            }),
        };
        sources.push(row);
    }
    json!({
        "sources": sources,
        "sources_count": map.sources.len(),
        "sources_with_content": with_content,
        "names_count": map.names.len(),
        "segment_count": map.segment_count,
    })
}

/// Resolve a manifest's output reference against the file
/// set: exact root-relative first, then by stripping leading
/// components until a suffix names a real file (esbuild
/// metafiles record paths from the build's working
/// directory, which may prefix the census root).
fn resolve_manifest_path(
    root: &Path,
    reference: &str,
    file_set: &BTreeSet<PathBuf>,
) -> Option<String> {
    let cleaned = reference.replace('\\', "/");
    let direct = root.join(&cleaned);
    if file_set.contains(&direct) {
        return Some(cleaned.trim_start_matches("./").to_string());
    }
    let parts: Vec<&str> = cleaned.split('/').collect();
    for skip in 1..parts.len() {
        let suffix = parts[skip..].join("/");
        if file_set.contains(&root.join(&suffix)) {
            return Some(suffix);
        }
    }
    // Manifest paths are relative to wherever the build
    // ran, which need not be the census root or the
    // manifest's own directory (an esbuild metafile says
    // `dist/main.js` for a file the census sees at
    // `assets/main.js`). A unique-basename match is the
    // last resort; an ambiguous basename refuses rather
    // than guesses.
    let base = parts.last()?;
    let mut matches = file_set.iter().filter(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy() == *base)
            .unwrap_or(false)
    });
    match (matches.next(), matches.next()) {
        (Some(only), None) => Some(relative_string(root, only)),
        _ => None,
    }
}

/// Resolve a relative import specifier from one generated
/// file against the generated-file set (the application
/// analyzer's candidate shape: exact, then extensions,
/// then directory indexes).
fn resolve_relative(
    root: &Path,
    from_relative: &str,
    specifier: &str,
    file_set: &BTreeSet<PathBuf>,
) -> Option<String> {
    let from_path = root.join(from_relative);
    let base = from_path.parent()?.join(specifier);
    let mut candidates = vec![base.clone()];
    for extension in JS_EXTENSIONS {
        candidates.push(base.with_extension(extension));
    }
    for extension in JS_EXTENSIONS {
        candidates.push(base.join(format!("index.{extension}")));
    }
    candidates
        .into_iter()
        .find(|candidate| file_set.contains(candidate))
        .map(|candidate| relative_string(root, &candidate))
}

/// Census one built-web-app directory. The returned facts
/// are the bundle census; unknowns ride along for the
/// caller's envelope.
pub fn census_bundle_tree(root: &Path) -> Result<BundleCensus, FathomError> {
    let mut unknowns: Vec<(String, String)> = Vec::new();
    let mut files = Vec::new();
    collect_files(root, 0, &mut files)?;
    files.sort();
    let file_set: BTreeSet<PathBuf> = files.iter().cloned().collect();

    // -- Inventory -------------------------------------------------
    let mut inventory = Vec::new();
    let mut kind_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut generated: Vec<String> = Vec::new();
    let mut map_files: Vec<String> = Vec::new();
    let mut html_files: Vec<String> = Vec::new();
    for file in &files {
        let relative = relative_string(root, file);
        let kind = classify(file);
        *kind_counts.entry(kind).or_insert(0) += 1;
        let bytes = fs::metadata(file).map(|m| m.len()).unwrap_or(0);
        let sha256 = match read_bounded(file, READ_BYTES_MAX) {
            Some(content) => Value::String(sha256_hex(&content)),
            None => {
                unknowns.push((
                    format!("file {relative}"),
                    "file exceeds the read bound or is unreadable; inventoried by size only"
                        .to_string(),
                ));
                Value::Null
            }
        };
        match kind {
            "generated_js" => generated.push(relative.clone()),
            "source_map" => map_files.push(relative.clone()),
            "html" => html_files.push(relative.clone()),
            _ => {}
        }
        inventory.push(json!({
            "path": relative,
            "kind": kind,
            "bytes": bytes,
            "sha256": sha256,
        }));
    }

    // -- HTML references and entry points --------------------------
    let mut html_references = Vec::new();
    let mut entry_points: Vec<Value> = Vec::new();
    let mut entry_keys: BTreeSet<(String, String)> = BTreeSet::new();
    let mut add_entry = |file: &str, via: &str, from: &str| {
        if entry_keys.insert((file.to_string(), via.to_string())) {
            entry_points.push(json!({"file": file, "via": via, "from": from}));
        }
    };
    for relative in &html_files {
        let Some(content) = read_bounded(&root.join(relative), READ_BYTES_MAX) else {
            continue;
        };
        let text = String::from_utf8_lossy(&content);
        for reference in extract_html_references(&text) {
            let resolved = resolve_html_reference(root, relative, &reference.reference, &file_set);
            html_references.push(json!({
                "html": relative,
                "reference": reference.reference,
                "kind": reference.kind,
                "module": reference.is_module,
                "resolved": resolved,
            }));
            if reference.kind == "script" {
                if let Some(resolved) =
                    resolve_html_reference(root, relative, &reference.reference, &file_set)
                {
                    add_entry(&resolved, "html", relative);
                }
            }
        }
    }

    // -- Manifests ---------------------------------------------------
    let mut manifests = Vec::new();
    let mut edges: BTreeSet<(String, String, String)> = BTreeSet::new();
    for file in &files {
        let relative = relative_string(root, file);
        if classify(file) != "asset_manifest" {
            continue;
        }
        let Some(content) = read_bounded(file, READ_BYTES_MAX) else {
            continue;
        };
        let Ok(document) = serde_json::from_slice::<Value>(&content) else {
            unknowns.push((
                format!("manifest {relative}"),
                "manifest is not a JSON document; not interpreted".to_string(),
            ));
            continue;
        };
        if let Some(outputs) = document.get("outputs").and_then(Value::as_object) {
            // esbuild metafile.
            let mut entry_count = 0usize;
            for (output_ref, output) in outputs {
                let Some(resolved) = resolve_manifest_path(root, output_ref, &file_set) else {
                    continue;
                };
                if output.get("entryPoint").is_some() {
                    entry_count += 1;
                    add_entry(&resolved, "esbuild-metafile", &relative);
                }
                if let Some(imports) = output.get("imports").and_then(Value::as_array) {
                    for import in imports {
                        let (Some(path), Some(kind)) = (
                            import.get("path").and_then(Value::as_str),
                            import.get("kind").and_then(Value::as_str),
                        ) else {
                            continue;
                        };
                        if let Some(target) = resolve_manifest_path(root, path, &file_set) {
                            let kind = match kind {
                                "dynamic-import" => "dynamic",
                                _ => "static",
                            };
                            edges.insert((resolved.clone(), target, kind.to_string()));
                        }
                    }
                }
            }
            manifests.push(json!({
                "path": relative,
                "format": "esbuild",
                "entries": entry_count,
                "outputs": outputs.len(),
            }));
        } else if let Some(paths_map) = document.get("paths").and_then(Value::as_object) {
            // Django staticfiles manifest.
            manifests.push(json!({
                "path": relative,
                "format": "django-staticfiles",
                "entries": paths_map.len(),
                "static_paths": Value::Object(
                    paths_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                ),
            }));
        } else if document.get("entrypoints").is_some() {
            // Webpack asset-manifest.
            let entrypoints = document
                .get("entrypoints")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut entry_count = 0usize;
            for entry in &entrypoints {
                if let Some(name) = entry.as_str() {
                    if let Some(resolved) = resolve_manifest_path(root, name, &file_set) {
                        entry_count += 1;
                        add_entry(&resolved, "webpack-manifest", &relative);
                    }
                }
            }
            manifests.push(json!({
                "path": relative,
                "format": "webpack",
                "entries": entry_count,
            }));
        } else {
            // Vite manifest: an object whose values carry
            // `file` / `isEntry` / `imports`.
            let mut entry_count = 0usize;
            let mut chunk_files: BTreeMap<String, String> = BTreeMap::new();
            if let Some(object) = document.as_object() {
                for (key, entry) in object {
                    if let Some(file) = entry.get("file").and_then(Value::as_str) {
                        if let Some(resolved) = resolve_manifest_path(root, file, &file_set) {
                            chunk_files.insert(key.clone(), resolved);
                        }
                    }
                }
                for (key, entry) in object {
                    let Some(source_file) = chunk_files.get(key) else {
                        continue;
                    };
                    if entry.get("isEntry").and_then(Value::as_bool) == Some(true) {
                        entry_count += 1;
                        add_entry(source_file, "vite-manifest", &relative);
                    }
                    for (field, kind) in [("imports", "static"), ("dynamicImports", "dynamic")] {
                        if let Some(imports) = entry.get(field).and_then(Value::as_array) {
                            for import in imports {
                                if let Some(key) = import.as_str() {
                                    if let Some(target) = chunk_files.get(key) {
                                        edges.insert((
                                            source_file.clone(),
                                            target.clone(),
                                            kind.to_string(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if entry_count > 0 || !chunk_files.is_empty() {
                manifests.push(json!({
                    "path": relative,
                    "format": "vite",
                    "entries": entry_count,
                    "chunks": chunk_files.len(),
                }));
            } else {
                unknowns.push((
                    format!("manifest {relative}"),
                    "JSON manifest in no recognized format (vite, webpack, esbuild, \
                     django-staticfiles); inventoried, not interpreted"
                        .to_string(),
                ));
            }
        }
    }

    // -- Generated files: analysis, string census, map pairing ------
    let generated_set: BTreeSet<String> = generated.iter().cloned().collect();
    let mut generated_rows = Vec::new();
    let mut external_specifiers: BTreeSet<String> = BTreeSet::new();
    let mut url_string_files: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut string_rows = Vec::new();
    let mut total_literals = 0usize;
    let mut maps_by_generated: BTreeMap<String, Value> = BTreeMap::new();
    let mut parsed_maps: Vec<(String, String, SourceMap)> = Vec::new(); // (map id, generated, map)
    let mut referenced_maps: BTreeSet<String> = BTreeSet::new();
    let mut no_map_files: Vec<String> = Vec::new();

    for relative in &generated {
        let path = root.join(relative);
        let bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let content = read_bounded(&path, MODULE_BYTES_MAX);
        let mut row = json!({
            "path": relative,
            "bytes": bytes,
            "has_source_map": false,
            "source_map": Value::Null,
        });
        let Some(content) = content else {
            unknowns.push((
                format!("generated file {relative}"),
                "file exceeds the per-module read bound; inventoried, not analyzed".to_string(),
            ));
            generated_rows.push(row);
            continue;
        };
        let source = String::from_utf8_lossy(&content).into_owned();
        row["lines"] = json!(source.lines().count());
        let line_count = source.lines().count().max(1);
        row["minified_likely"] =
            json!(bytes / line_count as u64 > 200 || (line_count <= 3 && bytes > 1024));

        // Module facts: imports become chunk-graph edges.
        let facts = analyze_source(&path, &source);
        for import in &facts.imports {
            if import.source.starts_with('.') {
                if let Some(target) = resolve_relative(root, relative, &import.source, &file_set) {
                    if generated_set.contains(&target) {
                        edges.insert((relative.clone(), target, import.kind.clone()));
                    }
                }
            } else {
                external_specifiers.insert(import.source.clone());
            }
        }

        // String census.
        let strings = string_facts(&path, &source);
        total_literals += strings.literals;
        for url in &strings.url_strings {
            url_string_files
                .entry(url.clone())
                .or_default()
                .insert(relative.clone());
        }
        string_rows.push(json!({
            "file": relative,
            "string_literals": strings.literals,
            "distinct_strings": strings.distinct,
            "url_strings": strings.url_strings,
        }));

        // Source-map pairing.
        match source_mapping_url(&source) {
            Some(reference) if reference.starts_with("data:") => {
                match decode_data_uri(&reference)
                    .ok_or_else(|| {
                        FathomError::new(
                            ErrorCode::InvalidRequest,
                            "inline source map data URI did not decode",
                        )
                    })
                    .and_then(|text| parse_source_map(&text))
                {
                    Ok(map) => {
                        row["has_source_map"] = json!(true);
                        row["source_map"] = json!("inline");
                        parsed_maps.push((format!("inline:{relative}"), relative.clone(), map));
                    }
                    Err(error) => {
                        unknowns.push((
                            format!("inline source map of {relative}"),
                            format!("inline map did not parse: {}", error.message),
                        ));
                    }
                }
            }
            Some(reference) => {
                let map_relative = resolve_html_reference(root, relative, &reference, &file_set);
                match map_relative {
                    Some(map_relative) => {
                        referenced_maps.insert(map_relative.clone());
                        row["has_source_map"] = json!(true);
                        row["source_map"] = json!(map_relative);
                        let map_path = root.join(&map_relative);
                        match read_bounded(&map_path, MAP_BYTES_MAX)
                            .ok_or_else(|| {
                                FathomError::new(
                                    ErrorCode::ResourceConstraint,
                                    "source map exceeds the read bound",
                                )
                            })
                            .and_then(|content| {
                                String::from_utf8(content).map_err(|e| {
                                    FathomError::new(
                                        ErrorCode::InvalidRequest,
                                        format!("source map is not UTF-8: {e}"),
                                    )
                                })
                            })
                            .and_then(|text| parse_source_map(&text))
                        {
                            Ok(map) => parsed_maps.push((map_relative, relative.clone(), map)),
                            Err(error) => unknowns.push((
                                format!("source map {map_relative}"),
                                format!("map did not parse: {}", error.message),
                            )),
                        }
                    }
                    None => {
                        unknowns.push((
                            format!("source map of {relative}"),
                            format!(
                                "sourceMappingURL names {reference}, which is absent from the tree"
                            ),
                        ));
                    }
                }
            }
            None => {
                no_map_files.push(relative.clone());
            }
        }
        generated_rows.push(row);
    }

    // Maps present but never referenced still get a census.
    for relative in &map_files {
        if referenced_maps.contains(relative) {
            continue;
        }
        let map_path = root.join(relative);
        match read_bounded(&map_path, MAP_BYTES_MAX)
            .ok_or_else(|| {
                FathomError::new(
                    ErrorCode::ResourceConstraint,
                    "source map exceeds the read bound",
                )
            })
            .and_then(|content| {
                String::from_utf8(content).map_err(|e| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("source map is not UTF-8: {e}"),
                    )
                })
            })
            .and_then(|text| parse_source_map(&text))
        {
            Ok(map) => parsed_maps.push((relative.clone(), String::new(), map)),
            Err(error) => unknowns.push((
                format!("source map {relative}"),
                format!("map did not parse: {}", error.message),
            )),
        }
    }

    let mut source_map_rows = Vec::new();
    let mut total_sources = 0usize;
    let mut total_with_content = 0usize;
    for (map_id, generated_file, map) in &parsed_maps {
        let census = map_census(map);
        total_sources += census["sources_count"].as_u64().unwrap_or(0) as usize;
        total_with_content += census["sources_with_content"].as_u64().unwrap_or(0) as usize;
        let mut row = census;
        row["map"] = json!(map_id);
        row["generated"] = json!(if generated_file.is_empty() {
            Value::Null
        } else {
            Value::String(generated_file.clone())
        });
        source_map_rows.push(row);
    }
    for row in &source_map_rows {
        if let (Some(map_id), Some(generated)) = (
            row["map"].as_str().map(str::to_string),
            row["generated"].as_str().map(str::to_string),
        ) {
            maps_by_generated.insert(generated, json!(map_id));
        }
    }

    if !no_map_files.is_empty() {
        unknowns.push((
            "original sources of unmapped generated files".to_string(),
            format!(
                "{} generated file(s) carry no source map ({}); their original sources are \
                 not recoverable from the build output — structural census only",
                no_map_files.len(),
                no_map_files.join(", ")
            ),
        ));
    }

    let url_strings: Vec<Value> = url_string_files
        .iter()
        .take(URL_STRINGS_MAX)
        .map(|(value, files)| {
            json!({
                "value": value,
                "files": files.iter().collect::<Vec<_>>(),
            })
        })
        .collect();

    let facts = json!({
        "files": {
            "total": inventory.len(),
            "by_kind": kind_counts,
            "inventory": inventory,
        },
        "generated": generated_rows,
        "entry_points": entry_points,
        "html_references": html_references,
        "chunk_edges": edges
            .iter()
            .map(|(from, to, kind)| json!({"from": from, "to": to, "kind": kind}))
            .collect::<Vec<_>>(),
        "external_specifiers": external_specifiers.iter().collect::<Vec<_>>(),
        "manifests": manifests,
        "source_maps": source_map_rows,
        "recovered_sources": {
            "total": total_sources,
            "with_content": total_with_content,
            "without_content": total_sources - total_with_content,
        },
        "string_census": {
            "total_literals": total_literals,
            "files": string_rows,
        },
        "url_strings": url_strings,
        "url_strings_truncated": url_string_files.len() > URL_STRINGS_MAX,
    });
    Ok(BundleCensus { facts, unknowns })
}

/// Resolve an HTML/manifest reference against the tree:
/// root-relative references resolve from the census root,
/// relative references from the referencing file's
/// directory. Returns the root-relative path when the
/// target exists in the file set.
fn resolve_html_reference(
    root: &Path,
    from_relative: &str,
    reference: &str,
    file_set: &BTreeSet<PathBuf>,
) -> Option<String> {
    let cleaned = reference.split(['?', '#']).next().unwrap_or(reference);
    if cleaned.is_empty()
        || cleaned.starts_with("http://")
        || cleaned.starts_with("https://")
        || cleaned.starts_with("data:")
        || cleaned.starts_with("//")
    {
        return None;
    }
    let candidate = if let Some(stripped) = cleaned.strip_prefix('/') {
        root.join(stripped)
    } else {
        root.join(from_relative)
            .parent()
            .map(|parent| parent.join(cleaned))
            .unwrap_or_else(|| root.join(cleaned))
    };
    // Normalize `.` / `..` components lexically.
    let mut normalized = PathBuf::new();
    for component in candidate.components() {
        use std::path::Component;
        match component {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    if file_set.contains(&normalized) {
        Some(relative_string(root, &normalized))
    } else {
        None
    }
}

/// `census_js_bundle`: census one built web application.
pub fn census_js_bundle(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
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
    let census = census_bundle_tree(&root)?;
    let mut evidence = Evidence::new("census_js_bundle", "javascript");
    let total = census.facts["files"]["total"].as_u64().unwrap_or(0);
    evidence.add_finding(
        Finding::new("js_bundle_census", Confidence::Observed, census.facts)
            .with_limitation(
                "entry points are read from HTML script references and the vite, webpack, \
                 esbuild, and django-staticfiles manifest formats; a build whose entry \
                 structure lives only in bundler configuration is inventoried, not traced",
            )
            .with_limitation(
                "the string census is a static literal census: strings built at runtime \
                 are not strings in the file and are not reported",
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

    fn fixture_config(root: &Path) -> Config {
        Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap()
    }

    fn copy_dir(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        let mut children: Vec<PathBuf> = fs::read_dir(from)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        children.sort();
        for child in children {
            let dest = to.join(child.file_name().unwrap());
            if child.is_dir() {
                copy_dir(&child, &dest);
            } else {
                fs::copy(&child, &dest).unwrap();
            }
        }
    }

    fn run_fixture(test_name: &str, fixture: &str) -> (PathBuf, Value) {
        let root = std::env::temp_dir().join(format!(
            "fathom-bundle-test-{}-{test_name}",
            std::process::id()
        ));
        let app = root.join("app");
        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(fixture);
        copy_dir(&fixture_dir, &app);
        let config = fixture_config(&root);
        let args = json!({"target": app.display().to_string()});
        let value = census_js_bundle(&Registry::new(), &config, &args).unwrap();
        (root, value)
    }

    fn census_facts(value: &Value) -> &Value {
        &value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["kind"] == "js_bundle_census")
            .expect("js_bundle_census finding")["facts"]
    }

    // -- Validation: a real esbuild build with source maps ---
    // Fixture built from this lane's own sources with
    // esbuild 0.28.2: `esbuild src/main.js --bundle
    // --splitting --format=esm --minify --sourcemap
    // --metafile=dist/meta.json --outdir=dist`, plus a
    // hand-authored index.html.

    #[test]
    fn validation_esbuild_map_fixture() {
        let (root, value) = run_fixture("esbuild-map", "bundle-esbuild-map");
        let facts = census_facts(&value);
        assert_eq!(facts["files"]["total"], 8);
        assert_eq!(facts["files"]["by_kind"]["generated_js"], 3);
        assert_eq!(facts["files"]["by_kind"]["source_map"], 3);

        let entries = facts["entry_points"].as_array().unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e["file"] == "main.js" && e["via"] == "html"),
            "entries: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|e| e["file"] == "main.js" && e["via"] == "esbuild-metafile"),
            "entries: {entries:?}"
        );

        let maps = facts["source_maps"].as_array().unwrap();
        assert_eq!(maps.len(), 3, "maps: {maps:?}");
        assert_eq!(facts["recovered_sources"]["total"], 2);
        assert_eq!(facts["recovered_sources"]["with_content"], 2);
        assert_eq!(facts["recovered_sources"]["without_content"], 0);
        let main_map = maps
            .iter()
            .find(|m| m["map"] == "main.js.map")
            .expect("main map row");
        assert_eq!(main_map["generated"], "main.js");
        assert_eq!(main_map["sources"][0]["source"], "../src/main.js");
        assert_eq!(main_map["sources"][0]["has_content"], true);
        assert_eq!(main_map["sources"][0]["bytes"], 156);

        let edges = facts["chunk_edges"].as_array().unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e["from"] == "main.js" && e["to"] == "chunk-DZHEFDRF.js"),
            "edges: {edges:?}"
        );
        assert!(
            edges.iter().any(|e| e["from"] == "main.js"
                && e["to"] == "util-GHPBI6YO.js"
                && e["kind"] == "dynamic"),
            "edges: {edges:?}"
        );

        let urls: Vec<&str> = facts["url_strings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|u| u["value"].as_str())
            .collect();
        assert!(urls.contains(&"/api/items"), "url strings: {urls:?}");

        let generated = facts["generated"].as_array().unwrap();
        assert_eq!(generated.len(), 3);
        assert!(generated.iter().all(|g| g["has_source_map"] == true));
        fs::remove_dir_all(&root).ok();
    }

    // -- Validation: the same build without source maps ------

    #[test]
    fn validation_esbuild_nomap_fixture() {
        let (root, value) = run_fixture("esbuild-nomap", "bundle-esbuild-nomap");
        let facts = census_facts(&value);
        assert_eq!(facts["files"]["total"], 4);
        let generated = facts["generated"].as_array().unwrap();
        assert_eq!(generated.len(), 3);
        assert!(generated.iter().all(|g| g["has_source_map"] == false));
        assert_eq!(facts["recovered_sources"]["total"], 0);
        // The no-map limit is stated as an unknown, and the
        // structural census still names the route string.
        let unknowns = value["unknowns"].as_array().unwrap();
        assert!(
            unknowns
                .iter()
                .any(|u| u["reason"].as_str().unwrap_or("").contains("no source map")),
            "unknowns: {unknowns:?}"
        );
        let urls: Vec<&str> = facts["url_strings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|u| u["value"].as_str())
            .collect();
        assert!(urls.contains(&"/api/items"), "url strings: {urls:?}");
        let edges = facts["chunk_edges"].as_array().unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e["from"] == "main.js" && e["to"] == "chunk-KOULZS67.js"),
            "edges: {edges:?}"
        );
        fs::remove_dir_all(&root).ok();
    }

    // -- Adversarial ------------------------------------------

    #[test]
    fn validation_vite_and_webpack_manifest_fixtures() {
        // Hand-authored manifest shapes (vite's manifest.json
        // and webpack's asset-manifest.json) over planted
        // output files: entries and the chunk edge must come
        // from the manifests alone.
        let root = std::env::temp_dir().join(format!(
            "fathom-bundle-test-{}-manifests",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("assets")).unwrap();
        fs::create_dir_all(root.join("static/js")).unwrap();
        fs::write(
            &root.join("assets/main-abc.js"),
            "import \"./chunk-def.js\";\nconsole.log(\"vite entry\");\n",
        )
        .unwrap();
        fs::write(&root.join("assets/chunk-def.js"), "export const x = 1;\n").unwrap();
        fs::write(
            &root.join("manifest.json"),
            "{\"src/main.tsx\": {\"file\": \"assets/main-abc.js\", \"isEntry\": true, \"imports\": [\"_chunk.js\"]}, \"_chunk.js\": {\"file\": \"assets/chunk-def.js\"}}\n",
        )
        .unwrap();
        fs::write(
            &root.join("static/js/main.123.js"),
            "console.log(\"webpack entry\");\n",
        )
        .unwrap();
        fs::write(
            &root.join("asset-manifest.json"),
            "{\"files\": {\"main.js\": \"/static/js/main.123.js\"}, \"entrypoints\": [\"static/js/main.123.js\"]}\n",
        )
        .unwrap();
        let census = census_bundle_tree(&root).expect("census");
        let facts = &census.facts;
        let entries = facts["entry_points"].as_array().unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e["file"] == "assets/main-abc.js" && e["via"] == "vite-manifest"),
            "vite entry missing: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|e| e["file"] == "static/js/main.123.js" && e["via"] == "webpack-manifest"),
            "webpack entry missing: {entries:?}"
        );
        let formats: Vec<&str> = facts["manifests"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["format"].as_str())
            .collect();
        assert!(formats.contains(&"vite") && formats.contains(&"webpack"));
        let edges = facts["chunk_edges"].as_array().unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e["from"] == "assets/main-abc.js" && e["to"] == "assets/chunk-def.js"),
            "vite imports edge missing: {edges:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_referenced_map_missing_is_named() {
        let root = std::env::temp_dir().join(format!(
            "fathom-bundle-test-{}-missing-map",
            std::process::id()
        ));
        let app = root.join("app");
        fs::create_dir_all(&app).unwrap();
        fs::write(
            app.join("main.js"),
            "console.log(1);\n//# sourceMappingURL=gone.js.map\n",
        )
        .unwrap();
        let config = fixture_config(&root);
        let args = json!({"target": app.display().to_string()});
        let value = census_js_bundle(&Registry::new(), &config, &args).unwrap();
        let unknowns = value["unknowns"].as_array().unwrap();
        assert!(
            unknowns
                .iter()
                .any(|u| { u["reason"].as_str().unwrap_or("").contains("gone.js.map") }),
            "unknowns: {unknowns:?}"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_inline_data_uri_map_is_parsed() {
        // A one-source map, base64 data URI, hand-authored:
        // sources ["a.js"], sourcesContent ["x=1\n"], one
        // segment.
        let map_json = "{\"version\":3,\"sources\":[\"a.js\"],\"sourcesContent\":[\"x=1\\n\"],\"names\":[],\"mappings\":\"AAAA\"}";
        let encoded = base64_encode(map_json.as_bytes());
        let root = std::env::temp_dir().join(format!(
            "fathom-bundle-test-{}-inline-map",
            std::process::id()
        ));
        let app = root.join("app");
        fs::create_dir_all(&app).unwrap();
        fs::write(
            app.join("main.js"),
            format!("var x=1;\n//# sourceMappingURL=data:application/json;base64,{encoded}\n"),
        )
        .unwrap();
        let config = fixture_config(&root);
        let args = json!({"target": app.display().to_string()});
        let value = census_js_bundle(&Registry::new(), &config, &args).unwrap();
        let facts = census_facts(&value);
        assert_eq!(facts["recovered_sources"]["total"], 1);
        assert_eq!(facts["recovered_sources"]["with_content"], 1);
        let maps = facts["source_maps"].as_array().unwrap();
        assert_eq!(maps[0]["map"], "inline:main.js");
        assert_eq!(maps[0]["sources"][0]["source"], "a.js");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn twin_run_is_byte_identical() {
        let (root, first) = run_fixture("twin", "bundle-esbuild-map");
        let config = fixture_config(&root);
        let app = root.join("app");
        let args = json!({"target": app.display().to_string()});
        let second = census_js_bundle(&Registry::new(), &config, &args).unwrap();
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap()
        );
        fs::remove_dir_all(&root).ok();
    }

    // -- Regression: multi-byte characters in the HTML scan --
    // `starts_with_ci` sliced the scanned text at the prefix's
    // byte length; a multi-byte character straddling that index
    // panicked the whole census (the body-toy specimen,
    // 2026-12-30: an inline script holding a multiplication
    // sign within the window after a `<`). The scan now compares
    // on bytes, and the percent decoder reads its hex pair from
    // the byte view for the same reason.

    #[test]
    fn html_scan_multibyte_window_no_panic() {
        // 2-byte char straddling the "<script" window (byte 7).
        assert!(extract_html_references("<abcde× rest").is_empty());
        // 3-byte char straddling the "<link" window (byte 5)
        // while the "<script" window ends on a boundary.
        assert!(extract_html_references("<abc€x rest").is_empty());
        // 4-byte char straddling the "<script" window.
        assert!(extract_html_references("<abcd𝄞 rest").is_empty());
        // A real tag after the tricky text is still found, and
        // the case-insensitive match is unchanged.
        let refs = extract_html_references("<abcde× <SCRIPT SRC='./up.js'></SCRIPT>");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].reference, "./up.js");
        assert_eq!(refs[0].kind, "script");
    }

    #[test]
    fn percent_decode_multibyte_after_percent_no_panic() {
        assert_eq!(percent_decode("%41"), "A");
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("%zz"), "%zz");
        // A multi-byte character after `%` is not a hex pair:
        // it falls through to the literal copy, never a panic.
        assert_eq!(percent_decode("%×"), "%×");
        assert_eq!(percent_decode("%a×"), "%a×");
        assert_eq!(percent_decode("%あ"), "%あ");
        // The data-URI path that reaches the decoder.
        let decoded = decode_data_uri("data:application/json,a=%×").expect("data uri decodes");
        assert_eq!(decoded, "a=%×");
    }

    #[test]
    fn regression_multibyte_html_fixture() {
        let (root, value) = run_fixture("multibyte-html", "bundle-multibyte-html");
        let facts = census_facts(&value);
        assert_eq!(facts["files"]["total"], 2);
        let entries = facts["entry_points"].as_array().unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e["file"] == "main.js" && e["via"] == "html"),
            "entries: {entries:?}"
        );
        fs::remove_dir_all(&root).ok();
    }

    /// Test-side base64 encoder for the data-URI fixture.
    fn base64_encode(input: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b = [
                chunk[0] as u32,
                *chunk.get(1).unwrap_or(&0) as u32,
                *chunk.get(2).unwrap_or(&0) as u32,
            ];
            let n = (b[0] << 16) | (b[1] << 8) | b[2];
            out.push(ALPHABET[(n >> 18) as usize & 63] as char);
            out.push(ALPHABET[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                ALPHABET[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                ALPHABET[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }
}
