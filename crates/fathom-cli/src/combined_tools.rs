//! Composition-level tools that join providers: the
//! combined Python + JavaScript application census.
//!
//! `census_combined_app` takes the root of an application
//! of the common server shape — a Python backend with a
//! built JavaScript frontend — and returns the joint
//! picture neither single-language census gives: both
//! sides' censuses plus the seam between them.
//!
//! The seam has three parts, all static:
//! - template → bundle references: server templates
//!   (HTML/Jinja/Django) naming built assets, by `src` /
//!   `href`, `{% static %}`, or `url_for('static', ...)`;
//!   each reference resolved against the bundle inventory
//!   or reported unmatched;
//! - shared static-asset manifests (Django's
//!   `staticfiles.json`): every mapped file checked
//!   against the files actually present;
//! - API routes: route literals declared on the Python
//!   side joined against URL strings found in the
//!   generated JavaScript, with converter/parameter
//!   syntax normalized (`<int:id>`, `{id}`, `${id}` all
//!   read as `{}`); routes only one side names are
//!   reported as such, never silently dropped.

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::limits::FILE_COUNT_MAX;
use fathom_core::paths;
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, target_schema};

use fathom_js::bundle::{
    BUNDLE_ROOTS_MAX, BundleCensus, census_bundle_tree, extract_html_references,
};
use fathom_native::pycensus::{PythonCensus, census_python_tree};

/// Directory walk depth bound.
const WALK_DEPTH_MAX: usize = 32;
/// Per-file read bound for template scans.
const READ_BYTES_MAX: u64 = 16_777_216;
/// Template files scanned for references.
const TEMPLATE_EXTENSIONS: [&str; 6] = ["html", "htm", "jinja", "jinja2", "tpl", "tera"];

/// Register the combined-app census on the core spine.
pub fn register(registry: &mut Registry) {
    registry.register(
        descriptor(
            "census_combined_app",
            ToolClass::Read,
            "core",
            "Combined census of a Python application with a built JavaScript frontend: \
             the Python tree census, the JS bundle census of each detected frontend \
             root, and the seam between them — template-to-bundle references, shared \
             static-asset manifests, and API routes joined across both sides",
            target_schema(),
        ),
        Arc::new(census_combined_app),
    );
}

/// Collect every directory under `root` (including `root`),
/// sorted, bounded.
fn collect_dirs(root: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > WALK_DEPTH_MAX || out.len() >= FILE_COUNT_MAX {
        return;
    }
    out.push(root.to_path_buf());
    let Ok(read) = fs::read_dir(root) else {
        return;
    };
    let mut children: Vec<PathBuf> = read.filter_map(|e| e.ok().map(|e| e.path())).collect();
    children.sort();
    for child in children {
        if child
            .file_name()
            .is_some_and(|n| n == ".git" || n == "node_modules")
        {
            continue;
        }
        if fs::symlink_metadata(&child).is_ok_and(|m| m.file_type().is_dir()) {
            collect_dirs(&child, depth + 1, out);
        }
    }
}

/// Collect every file under `root`, sorted, bounded (the
/// template scan's own walk).
fn collect_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > WALK_DEPTH_MAX || out.len() >= FILE_COUNT_MAX {
        return;
    }
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = read.filter_map(|e| e.ok().map(|e| e.path())).collect();
    children.sort();
    for child in children {
        if child
            .file_name()
            .is_some_and(|n| n == ".git" || n == "node_modules")
        {
            continue;
        }
        match fs::symlink_metadata(&child).map(|m| m.file_type()).ok() {
            Some(ft) if ft.is_dir() => collect_files(&child, depth + 1, out),
            Some(ft) if ft.is_symlink() => {}
            Some(_) => out.push(child),
            None => {}
        }
    }
}

fn relative_string(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Detect frontend bundle roots: directories directly
/// containing a generated-JS or HTML file, or an asset
/// manifest (a Django static root carries `staticfiles.json`
/// beside the asset directories), pruned to the shallowest
/// set (a directory inside another candidate is the
/// candidate's own subtree).
fn detect_bundle_roots(root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    collect_dirs(root, 0, &mut dirs);
    let mut candidates: Vec<PathBuf> = Vec::new();
    for dir in &dirs {
        let Ok(read) = fs::read_dir(dir) else {
            continue;
        };
        let qualifies = read.filter_map(|e| e.ok()).any(|entry| {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            name.ends_with(".js")
                || name.ends_with(".mjs")
                || name.ends_with(".cjs")
                || name.ends_with(".html")
                || name.ends_with(".htm")
                || name == "manifest.json"
                || name == "asset-manifest.json"
                || name == "meta.json"
                || name == "staticfiles.json"
        });
        if qualifies {
            candidates.push(dir.clone());
        }
    }
    candidates.sort();
    let mut pruned: Vec<PathBuf> = Vec::new();
    for candidate in candidates {
        if pruned.iter().any(|kept| candidate.starts_with(kept)) {
            continue;
        }
        pruned.push(candidate);
    }
    pruned
}

/// Normalize a route or URL for the join: leading slash,
/// no trailing slash, no query/fragment, every parameter
/// spelling (`<int:id>`, `<id>`, `{id}`, `${id}`, `:id`)
/// read as `{}`, and an all-digits segment read as `{}`
/// (a concrete id where the other side declares a
/// parameter).
fn normalize_route(raw: &str) -> String {
    let mut value = raw.split(['?', '#']).next().unwrap_or(raw).to_string();
    if !value.starts_with('/') {
        value = format!("/{value}");
    }
    while value.len() > 1 && value.ends_with('/') {
        value.pop();
    }
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '<' => {
                for next in chars.by_ref() {
                    if next == '>' {
                        break;
                    }
                }
                out.push_str("{}");
            }
            '{' => {
                for next in chars.by_ref() {
                    if next == '}' {
                        break;
                    }
                }
                out.push_str("{}");
            }
            '$' if chars.peek() == Some(&'{') => {
                chars.next();
                for next in chars.by_ref() {
                    if next == '}' {
                        break;
                    }
                }
                out.push_str("{}");
            }
            ':' => {
                // `:param` path segment (express-style, seen
                // in JS-side route tables).
                let mut name = String::new();
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_alphanumeric() || next == '_' {
                        name.push(next);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if name.is_empty() {
                    out.push(':');
                } else {
                    out.push_str("{}");
                }
            }
            _ => out.push(c),
        }
    }
    // A path segment that is all digits is a concrete id
    // where the other side declares a parameter.
    out.split('/')
        .map(|segment| {
            if !segment.is_empty() && segment.chars().all(|c| c.is_ascii_digit()) {
                "{}"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether a JS URL string is asset-like (its last segment
/// names a file) rather than route-like.
fn is_asset_like(url: &str) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let last = path.rsplit('/').next().unwrap_or("");
    last.contains('.')
}

/// Extract `{% static 'x' %}` and
/// `url_for('static', filename='x')` references from a
/// template's text.
fn extract_static_references(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (index, _) in text.match_indices("{% static") {
        let rest = &text[index..];
        if let Some(literal) = first_quoted(rest) {
            out.push(literal);
        }
    }
    for (index, _) in text.match_indices("url_for(") {
        let rest = &text[index..];
        if first_quoted(rest).as_deref() == Some("static") {
            if let Some(start) = rest.find("filename") {
                if let Some(literal) = first_quoted(&rest[start..]) {
                    out.push(literal);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The first quoted string in `text`.
fn first_quoted(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != quote {
                j += 1;
            }
            if j < bytes.len() {
                return Some(text[start..j].to_string());
            }
            return None;
        }
        i += 1;
    }
    None
}

/// `census_combined_app`: the joint census.
pub fn census_combined_app(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(
        config,
        Path::new(fathom_core::registry::require_str(args, "target")?),
    )?;
    if !target.is_dir() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "combined census target must be an application directory",
        ));
    }
    let root = target;
    let mut evidence = Evidence::new("census_combined_app", "core");
    let mut unknowns: Vec<(String, String)> = Vec::new();

    // -- The two sides -----------------------------------------
    let python: PythonCensus = census_python_tree(&root)?;
    for (aspect, reason) in &python.unknowns {
        unknowns.push((format!("python: {aspect}"), reason.clone()));
    }
    evidence.add_finding(Finding::new(
        "python_app_census",
        Confidence::Observed,
        python.facts.clone(),
    ));

    let bundle_roots = detect_bundle_roots(&root);
    let mut bundles: Vec<(String, BundleCensus)> = Vec::new();
    if bundle_roots.is_empty() {
        unknowns.push((
            "javascript bundle".to_string(),
            "no frontend bundle root detected (no directory directly containing a \
             generated JS or HTML file)"
                .to_string(),
        ));
    }
    for (index, bundle_root) in bundle_roots.iter().enumerate() {
        if index >= BUNDLE_ROOTS_MAX {
            unknowns.push((
                "javascript bundle roots".to_string(),
                format!(
                    "more than {BUNDLE_ROOTS_MAX} candidate bundle roots; the remainder \
                     were not censused"
                ),
            ));
            break;
        }
        let relative_root = relative_string(&root, bundle_root);
        match census_bundle_tree(bundle_root) {
            Ok(census) => {
                for (aspect, reason) in &census.unknowns {
                    unknowns.push((format!("js ({relative_root}): {aspect}"), reason.clone()));
                }
                evidence.add_finding(
                    Finding::new(
                        "js_bundle_census",
                        Confidence::Observed,
                        census.facts.clone(),
                    )
                    .with_location(relative_root.clone()),
                );
                bundles.push((relative_root, census));
            }
            Err(error) => {
                unknowns.push((
                    format!("js bundle at {relative_root}"),
                    format!("bundle census failed: {}", error.message),
                ));
            }
        }
    }

    // -- Seam 1: template → bundle references --------------------
    // Every path a template could name: app-relative and
    // bundle-relative spellings of each inventoried file.
    let mut matchable: BTreeMap<String, String> = BTreeMap::new(); // spelling → resolved app-relative path
    for (bundle_root_relative, census) in &bundles {
        if let Some(inventory) = census.facts["files"]["inventory"].as_array() {
            for row in inventory {
                let Some(within) = row["path"].as_str() else {
                    continue;
                };
                let app_relative = if bundle_root_relative.is_empty() {
                    within.to_string()
                } else {
                    format!("{bundle_root_relative}/{within}")
                };
                matchable
                    .entry(within.to_string())
                    .or_insert_with(|| app_relative.clone());
                matchable
                    .entry(app_relative.clone())
                    .or_insert(app_relative);
            }
        }
    }
    let mut all_files = Vec::new();
    collect_files(&root, 0, &mut all_files);
    let mut template_references: Vec<Value> = Vec::new();
    let mut templates_scanned = 0usize;
    for file in &all_files {
        let ext = file
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !TEMPLATE_EXTENSIONS.contains(&ext.as_str()) {
            continue;
        }
        let relative = relative_string(&root, file);
        // A template that cannot be scanned is recorded as an
        // unknown (CORE-F4), never silently skipped: the census
        // must not imply coverage of a file it did not read.
        let content = match fs::metadata(file) {
            Ok(meta) if meta.len() > READ_BYTES_MAX => {
                unknowns.push((
                    format!("template scan: {relative}"),
                    format!(
                        "template exceeds READ_BYTES_MAX ({READ_BYTES_MAX} bytes); \
                         not scanned"
                    ),
                ));
                continue;
            }
            Ok(_) => match fs::read(file) {
                Ok(content) => content,
                Err(error) => {
                    unknowns.push((
                        format!("template scan: {relative}"),
                        format!("template could not be read: {error}"),
                    ));
                    continue;
                }
            },
            Err(error) => {
                unknowns.push((
                    format!("template scan: {relative}"),
                    format!("template metadata could not be read: {error}"),
                ));
                continue;
            }
        };
        templates_scanned += 1;
        let text = String::from_utf8_lossy(&content);
        let mut references: Vec<(String, String)> = Vec::new(); // (reference, via)
        for html_ref in extract_html_references(&text) {
            // An attribute value that IS a template
            // expression (`src="{% static 'x.js' %}"`,
            // `src="{{ url_for(...) }}"`) is covered by
            // the dedicated extractors below; the raw
            // expression text is not a reference.
            if html_ref.reference.contains("{%") || html_ref.reference.contains("{{") {
                continue;
            }
            if html_ref.kind == "script" || html_ref.kind == "modulepreload" {
                references.push((html_ref.reference, format!("html-{}", html_ref.kind)));
            }
        }
        for static_ref in extract_static_references(&text) {
            references.push((static_ref, "static-tag".to_string()));
        }
        references.sort();
        references.dedup();
        for (reference, via) in references {
            if reference.starts_with("http://")
                || reference.starts_with("https://")
                || reference.starts_with("data:")
                || reference.starts_with("//")
            {
                continue;
            }
            let cleaned = reference
                .split(['?', '#'])
                .next()
                .unwrap_or(&reference)
                .trim_start_matches('/')
                .to_string();
            let resolved = matchable.get(&cleaned).cloned().or_else(|| {
                // Templates commonly spell the path from the
                // static root: try stripping a leading
                // `static/` the matchable set may not carry,
                // and try suffix matching as a last resort.
                let stripped = cleaned.strip_prefix("static/").unwrap_or(&cleaned);
                matchable.get(stripped).cloned().or_else(|| {
                    matchable
                        .iter()
                        .find(|(spelling, _)| {
                            spelling.ends_with(&format!("/{cleaned}"))
                                || spelling.ends_with(&format!("/{stripped}"))
                        })
                        .map(|(_, resolved)| resolved.clone())
                })
            });
            template_references.push(json!({
                "template": relative,
                "reference": reference,
                "via": via,
                "resolved": resolved,
            }));
        }
    }

    // -- Seam 2: shared static manifests --------------------------
    let mut manifest_rows = Vec::new();
    for (_, census) in &bundles {
        if let Some(manifests) = census.facts["manifests"].as_array() {
            for manifest in manifests {
                if manifest["format"].as_str() != Some("django-staticfiles") {
                    continue;
                }
                let mut present = 0usize;
                let mut missing: Vec<String> = Vec::new();
                if let Some(paths_map) = manifest["static_paths"].as_object() {
                    for (logical, hashed) in paths_map {
                        let hashed = hashed.as_str().unwrap_or("");
                        let found = matchable.contains_key(hashed)
                            || matchable
                                .iter()
                                .any(|(spelling, _)| spelling.ends_with(&format!("/{hashed}")));
                        if found {
                            present += 1;
                        } else {
                            missing.push(format!("{logical} -> {hashed}"));
                        }
                    }
                }
                manifest_rows.push(json!({
                    "manifest": manifest["path"],
                    "entries": manifest["entries"],
                    "present": present,
                    "missing": missing,
                }));
            }
        }
    }

    // -- Seam 3: API routes ---------------------------------------
    let mut python_routes: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    if let Some(routes) = python.facts["routes"].as_array() {
        for route in routes {
            if let Some(path) = route["path"].as_str() {
                python_routes
                    .entry(normalize_route(path))
                    .or_default()
                    .push(route.clone());
            }
        }
    }
    let mut js_urls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut js_asset_like = 0usize;
    for (_, census) in &bundles {
        if let Some(urls) = census.facts["url_strings"].as_array() {
            for row in urls {
                let Some(value) = row["value"].as_str() else {
                    continue;
                };
                if value.starts_with("http://") || value.starts_with("https://") {
                    continue; // absolute URLs name another origin, not a route here
                }
                if is_asset_like(value) {
                    js_asset_like += 1;
                    continue;
                }
                let files = js_urls.entry(normalize_route(value)).or_default();
                if let Some(list) = row["files"].as_array() {
                    for file in list {
                        if let Some(file) = file.as_str() {
                            files.insert(file.to_string());
                        }
                    }
                }
            }
        }
    }
    let mut matched: Vec<Value> = Vec::new();
    let mut python_only: Vec<String> = Vec::new();
    for (route, declarations) in &python_routes {
        match js_urls.get(route) {
            Some(files) => matched.push(json!({
                "route": route,
                "python": declarations,
                "js_files": files.iter().collect::<Vec<_>>(),
            })),
            None => python_only.push(route.clone()),
        }
    }
    let js_only: Vec<String> = js_urls
        .keys()
        .filter(|route| !python_routes.contains_key(*route))
        .cloned()
        .collect();

    evidence.add_finding(
        Finding::new(
            "combined_app_seam",
            Confidence::Derived,
            json!({
                "templates_scanned": templates_scanned,
                "template_references": template_references,
                "static_manifests": manifest_rows,
                "api_routes": {
                    "matched": matched,
                    "python_only": python_only,
                    "js_only": js_only,
                    "js_asset_like_excluded": js_asset_like,
                },
            }),
        )
        .with_limitation(
            "route matching is literal-after-normalization: a route assembled at \
             runtime on either side, spelled through a variable, or identified by \
             a non-numeric slug does not join",
        )
        .with_limitation(
            "JS URL strings whose last segment contains a dot are treated as asset \
             references and excluded from the route join (counted, not hidden)",
        ),
    );
    for (aspect, reason) in unknowns {
        evidence.add_unknown(aspect, reason);
    }
    evidence.coverage.examined = all_files.len() as u64;
    evidence.coverage.total = all_files.len() as u64;
    // Exhaustive only when nothing stands recorded as unknown
    // (CORE-F4): a census that could not cover part of its
    // subject must not claim exhaustive coverage of it.
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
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

    fn write_file(root: &Path, relative: &str, contents: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    /// A minimal combined app, all literals: a Flask-style
    /// Python backend, one template, and a static bundle
    /// with a Django staticfiles manifest.
    fn build_app(test_name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "fathom-combined-test-{}-{test_name}",
            std::process::id()
        ));
        let app = root.join("app");
        write_file(
            &app,
            "server.py",
            "from flask import Flask\napp = Flask(__name__)\n\n@app.route(\"/api/items\")\ndef items():\n    return []\n\n@app.get(\"/api/users/<int:user_id>\")\ndef user(user_id):\n    return {}\n\n@app.route(\"/api/health\")\ndef health():\n    return \"ok\"\n",
        );
        write_file(
            &app,
            "templates/index.html",
            "<html><head><script type=\"module\" src=\"/static/assets/main.js\"></script>\n<script src=\"/static/assets/gone.js\"></script>\n<script src=\"{% static 'assets/chunk.js' %}\"></script>\n</head><body></body></html>\n",
        );
        write_file(
            &app,
            "static/staticfiles.json",
            "{\"paths\": {\"assets/main.js\": \"assets/main.js\", \"assets/gone.js\": \"assets/gone.js\"}, \"version\": \"1.1\", \"hash\": \"0123abcd\"}",
        );
        write_file(
            &app,
            "static/assets/main.js",
            "fetch(\"/api/items\");\nfetch(\"/api/users/42\");\nfetch(\"/api/js-only\");\n//# sourceMappingURL=main.js.map\n",
        );
        write_file(
            &app,
            "static/assets/main.js.map",
            "{\"version\":3,\"sources\":[\"../src/main.js\"],\"sourcesContent\":[\"fetch('/api/items');\\n\"],\"names\":[],\"mappings\":\"AAAA\"}",
        );
        write_file(&app, "static/assets/chunk.js", "console.log(\"chunk\");\n");
        root
    }

    fn run_app(test_name: &str) -> (PathBuf, Value) {
        let root = build_app(test_name);
        let app = root.join("app");
        let config = fixture_config(&root);
        let args = json!({"target": app.display().to_string()});
        let value = census_combined_app(&Registry::new(), &config, &args).unwrap();
        (root, value)
    }

    fn seam_facts(value: &Value) -> &Value {
        &value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["kind"] == "combined_app_seam")
            .expect("combined_app_seam finding")["facts"]
    }

    #[test]
    fn validation_combined_fixture() {
        let (root, value) = run_app("validation");
        let kinds: Vec<&str> = value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["kind"].as_str())
            .collect();
        assert!(kinds.contains(&"python_app_census"), "kinds: {kinds:?}");
        assert!(kinds.contains(&"js_bundle_census"), "kinds: {kinds:?}");

        let seam = seam_facts(&value);
        assert_eq!(seam["templates_scanned"], 1);

        // Template references: two resolve into the bundle,
        // one names a file that is not there.
        let references = seam["template_references"].as_array().unwrap();
        let by_reference: BTreeMap<&str, &Value> = references
            .iter()
            .filter_map(|r| r["reference"].as_str().map(|s| (s, r)))
            .collect();
        assert_eq!(
            by_reference["/static/assets/main.js"]["resolved"],
            "static/assets/main.js"
        );
        assert_eq!(
            by_reference["assets/chunk.js"]["resolved"],
            "static/assets/chunk.js"
        );
        assert_eq!(
            by_reference["/static/assets/gone.js"]["resolved"],
            Value::Null
        );
        // The `{% static %}` script src contributes its
        // extracted reference only — never the raw
        // expression as a second, unresolvable reference.
        assert_eq!(references.len(), 3);
        assert!(
            references
                .iter()
                .all(|r| { !r["reference"].as_str().unwrap_or_default().contains("{%") }),
            "raw template expression leaked as a reference: {references:?}"
        );

        // The shared static manifest: one entry present,
        // one missing, both named.
        let manifests = seam["static_manifests"].as_array().unwrap();
        assert_eq!(manifests.len(), 1);
        assert_eq!(manifests[0]["present"], 1);
        assert_eq!(manifests[0]["missing"].as_array().unwrap().len(), 1);

        // Routes join across the seam: the parameterized
        // route matches the concrete JS call (digits read
        // as a parameter); each side's remainder is named.
        let matched = seam["api_routes"]["matched"].as_array().unwrap();
        let matched_routes: Vec<&str> =
            matched.iter().filter_map(|m| m["route"].as_str()).collect();
        assert!(
            matched_routes.contains(&"/api/items"),
            "matched: {matched_routes:?}"
        );
        assert!(
            matched_routes.contains(&"/api/users/{}"),
            "matched: {matched_routes:?}"
        );
        assert_eq!(seam["api_routes"]["python_only"], json!(["/api/health"]));
        assert_eq!(seam["api_routes"]["js_only"], json!(["/api/js-only"]));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_python_only_tree_reports_no_frontend() {
        let root = std::env::temp_dir().join(format!(
            "fathom-combined-test-{}-python-only",
            std::process::id()
        ));
        let app = root.join("app");
        write_file(&app, "server.py", "print('hello')\n");
        let config = fixture_config(&root);
        let args = json!({"target": app.display().to_string()});
        let value = census_combined_app(&Registry::new(), &config, &args).unwrap();
        let unknowns = value["unknowns"].as_array().unwrap();
        assert!(
            unknowns.iter().any(|u| u["reason"]
                .as_str()
                .unwrap_or("")
                .contains("no frontend bundle root")),
            "unknowns: {unknowns:?}"
        );
        let seam = seam_facts(&value);
        assert_eq!(seam["api_routes"]["matched"].as_array().unwrap().len(), 0);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn twin_run_is_byte_identical() {
        let (root, first) = run_app("twin");
        let config = fixture_config(&root);
        let app = root.join("app");
        let args = json!({"target": app.display().to_string()});
        let second = census_combined_app(&Registry::new(), &config, &args).unwrap();
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap()
        );
        fs::remove_dir_all(&root).ok();
    }
}
