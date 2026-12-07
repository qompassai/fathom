//! Hand-written HTML/CSS/JavaScript game census
//! (TOOLING-GAP-249-HTMLJS).
//!
//! Some holdings ship with no engine at all: a hand-
//! written HTML entry document, loose JavaScript and
//! CSS files, and media the scripts reference. The
//! proving artefact is originals pass #249, *Submerge*
//! (Hypnosis Mia): 53 files whose game census reported
//! engine "unknown" — fathom had no rung for the class —
//! and whose text lives in JavaScript template-string
//! content blocks no dialogue rung reads, so the pass
//! enumerated the structure by hand (script inventory,
//! content-block categories, control-marker counts).
//! This rung is that enumeration, mechanised:
//!
//! - a classification: `handwritten`, `export` (a known
//!   engine's web export), or `unclassified` — fail-
//!   closed, so an export-shaped tree is classified by
//!   its engine and ambiguity is reported, never forced
//!   into the hand-written class;
//! - the entry documents: external and inline scripts,
//!   stylesheets, and media references, each local
//!   reference resolved against the walked tree;
//! - the script inventory: every `.js` file with its
//!   size and SHA-256, whether a document references
//!   it, and its structure — function definitions,
//!   string and template-literal volume, `### SECTION`
//!   content-block headers grouped by section, and
//!   `[marker]` control tokens grouped by name;
//! - the style inventory: every `.css` file with its
//!   `url(...)` / `@import` references, resolved the
//!   same way.
//!
//! Classification discipline. Engine exports are
//! recognised by name markers (a `phaser*.js` file,
//! RPG Maker's `rpg_*.js` runtime, Construct's
//! `c2runtime.js`/`c3runtime.js`, a `tyrano/` path
//! segment, any `.wasm` payload) and by content
//! signatures the export's own runtime cannot ship
//! without (the Phaser namespace token inside its
//! bundle, Unity WebGL's loader entry points, Twine's
//! `<tw-storydata>` element). A library a page merely
//! loads (a renderer, a framework script) is not an
//! export signature: the signatures name engine
//! runtimes that generate the tree's shape. The
//! hand-written verdict additionally requires positive
//! structure — an HTML document, at least one script,
//! and at least one script carrying named functions
//! or template literals — and no bundle-shaped script
//! set: when every script is a single minified-style
//! blob, structure cannot be evidenced and the verdict
//! is `unclassified`, not `handwritten`.
//!
//! Honesty limits, stated once here and surfaced as
//! unknowns on every run: the JavaScript reader is a
//! lexer, not a parser — it separates code, comments,
//! string literals, template literals, and (by the
//! usual previous-token heuristic) regex literals, and
//! counts structure inside string content only, so a
//! marker mentioned in a comment is not a content
//! marker. Scripts a page loads dynamically (a module
//! registry fetching files by name at runtime) are
//! inventoried as files but their loading edge is not
//! traced. Template literals are scanned whole,
//! including any `${...}` interpolation, whose nested
//! strings are not counted separately.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{ARCHIVE_TARGET_BYTES_MAX, GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, FathomError>;

/// Largest text file (HTML/CSS/JS) read in full for
/// the census. A larger script is still sniffed for
/// export signatures over its first bytes and listed
/// with status `too_large`; its structure is not
/// counted.
const WEB_TEXT_BYTES_MAX: u64 = 8_388_608;
/// Bytes of an oversized script read for the export-
/// signature sniff.
const WEB_SNIFF_BYTES: usize = 1_048_576;
/// Distinct function names listed per script (the
/// distinct count itself is always exact).
const FUNCTION_NAMES_MAX: usize = 256;
/// Distinct section/marker names counted per script;
/// beyond the cap the census says so instead of
/// silently dropping names.
const CONTENT_NAMES_MAX: usize = 128;
/// A script counts as bundle-shaped (minified) when
/// it is at least this large and its longest line
/// exceeds the line bound: structure cannot be
/// evidenced from such a blob.
const BUNDLE_BYTES_MIN: u64 = 50_000;
const BUNDLE_LINE_MAX: usize = 20_000;

/// One walked file (relative path in `/` form).
struct WalkedFile {
    bytes: u64,
    ext: String,
    rel: String,
}

/// The bounded walk result (the `census_game_tree`
/// walk shape: name order, no directory symlinks).
struct Walk {
    capped: bool,
    files: Vec<WalkedFile>,
    unreadable: usize,
}

fn walk_tree(root: &Path) -> Walk {
    let mut walk = Walk {
        capped: false,
        files: Vec::new(),
        unreadable: 0,
    };
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        if walk.files.len() >= GAME_WALK_FILES_MAX || depth > GAME_WALK_DEPTH_MAX {
            walk.capped = true;
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => {
                walk.unreadable += 1;
                continue;
            }
        };
        let mut rows: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => {
                    let kind = match entry.file_type() {
                        Ok(kind) => kind,
                        Err(_) => {
                            walk.unreadable += 1;
                            continue;
                        }
                    };
                    rows.push((
                        entry.file_name().to_string_lossy().into_owned(),
                        entry.path(),
                        kind,
                    ));
                }
                Err(_) => walk.unreadable += 1,
            }
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path, kind) in rows {
            if walk.files.len() >= GAME_WALK_FILES_MAX {
                walk.capped = true;
                break;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if kind.is_dir() {
                stack.push((path, rel, depth + 1));
            } else if kind.is_file() {
                let bytes = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
                walk.files.push(WalkedFile {
                    bytes,
                    ext: extension_of(&name),
                    rel,
                });
            }
        }
    }
    walk
}

/// Lowercased final extension (no dot), or "".
fn extension_of(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, ext)| ext.to_lowercase())
        .unwrap_or_default()
}

/// Read a whole file, or None when it cannot be read.
fn read_file(path: &Path) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// Read at most `bound` bytes from the head of a file.
fn read_head(path: &Path, bound: usize) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let mut bytes = vec![0_u8; bound];
    let mut filled = 0;
    while filled < bound {
        let read = file.read(&mut bytes[filled..]).ok()?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    bytes.truncate(filled);
    Some(bytes)
}

/// Streaming SHA-256 of one file.
fn stream_sha256(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 65_536];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(hex_bytes(&hasher.finalize()))
}

/// Lowercase hex of a byte slice.
fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Count non-overlapping occurrences of `needle`.
fn count_occurrences(haystack: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    haystack.match_indices(needle).count()
}

/// Content structure counted inside string literals:
/// `### SECTION` block headers and `[marker]` control
/// tokens, each grouped by name.
#[derive(Default)]
struct ContentFacts {
    headers: BTreeMap<String, u64>,
    markers: BTreeMap<String, u64>,
    truncated: bool,
}

impl ContentFacts {
    fn bump(map: &mut BTreeMap<String, u64>, name: &str, truncated: &mut bool) {
        if let Some(count) = map.get_mut(name) {
            *count += 1;
        } else if map.len() < CONTENT_NAMES_MAX {
            map.insert(name.to_string(), 1);
        } else {
            *truncated = true;
        }
    }

    fn count(&mut self, content: &str) {
        for line in content.lines() {
            let line = line.trim_start();
            if let Some(rest) = line.strip_prefix("### ") {
                let token: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                    .collect();
                if token.len() >= 2
                    && token
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
                {
                    Self::bump(&mut self.headers, &token, &mut self.truncated);
                }
            }
        }
        let bytes = content.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'[' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_lowercase() {
                let mut j = i + 1;
                while j < bytes.len()
                    && (bytes[j].is_ascii_lowercase()
                        || bytes[j].is_ascii_digit()
                        || bytes[j] == b'-'
                        || bytes[j] == b'_')
                {
                    j += 1;
                }
                // A marker is `[name]` or `[name args...]`;
                // an index expression `[name]` in code is
                // not string content, so it never reaches
                // this scan.
                if j < bytes.len() && (bytes[j] == b']' || bytes[j].is_ascii_whitespace()) {
                    let name = &content[i + 1..j];
                    Self::bump(&mut self.markers, name, &mut self.truncated);
                }
                i = j;
            } else {
                i += 1;
            }
        }
    }
}

/// Everything the lexer counts in one script.
#[derive(Default)]
pub(crate) struct JsFacts {
    pub(crate) functions_total: u64,
    pub(crate) function_names: Vec<String>,
    pub(crate) function_names_total: u64,
    pub(crate) strings: u64,
    pub(crate) string_chars: u64,
    pub(crate) templates: u64,
    pub(crate) template_chars: u64,
    pub(crate) headers: BTreeMap<String, u64>,
    pub(crate) markers: BTreeMap<String, u64>,
    pub(crate) content_names_truncated: bool,
}

/// Skip whitespace and comments starting at `i`;
/// returns the first significant index.
fn skip_ws_comments(bytes: &[u8], mut i: usize) -> usize {
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        return i;
    }
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$' || byte >= 0x80
}

fn is_ident_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || byte >= 0x80
}

/// Keywords after which an operand (and so a regex
/// literal) may follow; any other identifier is an
/// operand itself.
fn is_operator_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "return"
            | "typeof"
            | "case"
            | "delete"
            | "void"
            | "in"
            | "of"
            | "new"
            | "instanceof"
            | "yield"
            | "await"
            | "throw"
            | "else"
            | "do"
    )
}

/// Lex one script's structure. A lexer, not a parser:
/// code, comments, strings, templates, and regex
/// literals (by the previous-token heuristic) are
/// separated, and content structure is counted inside
/// string content only.
pub(crate) fn js_facts(text: &str) -> JsFacts {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut facts = JsFacts::default();
    let mut content = ContentFacts::default();
    let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut prev_operand = false;
    let mut pending_name: Option<String> = None;
    let mut i = 0;
    while i < n {
        let byte = bytes[i];
        if byte.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments.
        if byte == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if byte == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        // Quoted strings.
        if byte == b'\'' || byte == b'"' {
            let quote = byte;
            let start = i + 1;
            let mut j = start;
            while j < n {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == quote || bytes[j] == b'\n' {
                    break;
                }
                j += 1;
            }
            let slice = &text[start..j.min(n)];
            facts.strings += 1;
            facts.string_chars += slice.chars().count() as u64;
            content.count(slice);
            i = if j < n && bytes[j] == quote { j + 1 } else { j };
            prev_operand = true;
            pending_name = None;
            continue;
        }
        // Template literals: scanned whole, `${...}`
        // interpolations included (see module doc).
        if byte == b'`' {
            let start = i + 1;
            let mut j = start;
            let mut depth = 0_usize;
            while j < n {
                match bytes[j] {
                    b'\\' => {
                        j += 2;
                        continue;
                    }
                    b'`' if depth == 0 => break,
                    b'$' if j + 1 < n && bytes[j + 1] == b'{' => {
                        depth += 1;
                        j += 2;
                        continue;
                    }
                    b'}' if depth > 0 => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            let slice = &text[start..j.min(n)];
            facts.templates += 1;
            facts.template_chars += slice.chars().count() as u64;
            content.count(slice);
            i = if j < n { j + 1 } else { j };
            prev_operand = true;
            pending_name = None;
            continue;
        }
        // Regex literal (previous-token heuristic).
        if byte == b'/' && !prev_operand {
            let mut j = i + 1;
            let mut in_class = false;
            while j < n {
                match bytes[j] {
                    b'\\' => {
                        j += 2;
                        continue;
                    }
                    b'[' => in_class = true,
                    b']' => in_class = false,
                    b'/' if !in_class => break,
                    b'\n' => break,
                    _ => {}
                }
                j += 1;
            }
            i = if j < n && bytes[j] == b'/' { j + 1 } else { j };
            while i < n && bytes[i].is_ascii_lowercase() {
                i += 1; // flags
            }
            prev_operand = true;
            pending_name = None;
            continue;
        }
        // Identifiers and keywords.
        if is_ident_start(byte) {
            let start = i;
            while i < n && is_ident_char(bytes[i]) {
                i += 1;
            }
            let ident = &text[start..i];
            if ident == "function" {
                facts.functions_total += 1;
                let mut j = skip_ws_comments(bytes, i);
                if j < n && bytes[j] == b'*' {
                    j = skip_ws_comments(bytes, j + 1);
                }
                if j < n && is_ident_start(bytes[j]) {
                    let name_start = j;
                    while j < n && is_ident_char(bytes[j]) {
                        j += 1;
                    }
                    names.insert(text[name_start..j].to_string());
                    pending_name = None;
                } else if let Some(name) = pending_name.take() {
                    names.insert(name);
                }
                prev_operand = true;
                continue;
            }
            if is_operator_keyword(ident) {
                prev_operand = false;
                pending_name = None;
                continue;
            }
            // Lookahead: a bare `=` after this identifier
            // makes it a pending assignment name (an
            // arrow or function expression that follows
            // belongs to it; `=>` itself is counted at
            // the punctuation level).
            let j = skip_ws_comments(bytes, i);
            if j < n
                && bytes[j] == b'='
                && (j + 1 >= n || (bytes[j + 1] != b'=' && bytes[j + 1] != b'>'))
            {
                pending_name = Some(ident.to_string());
            }
            prev_operand = true;
            continue;
        }
        // Numbers.
        if byte.is_ascii_digit() {
            while i < n
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_')
            {
                i += 1;
            }
            prev_operand = true;
            pending_name = None;
            continue;
        }
        // Arrow functions: `=>` at the punctuation
        // level covers `x => ...` and `(...) => ...`
        // alike; the function belongs to any pending
        // assignment name.
        if byte == b'=' && i + 1 < n && bytes[i + 1] == b'>' {
            facts.functions_total += 1;
            if let Some(name) = pending_name.take() {
                names.insert(name);
            }
            prev_operand = false;
            i += 2;
            continue;
        }
        // Punctuation.
        match byte {
            b'(' | b'[' | b'{' => prev_operand = false,
            b')' | b']' | b'}' => prev_operand = true,
            b'.' => prev_operand = true,
            b';' => {
                prev_operand = false;
                pending_name = None;
            }
            _ => prev_operand = false,
        }
        i += 1;
    }
    facts.function_names_total = names.len() as u64;
    facts.function_names = names.into_iter().take(FUNCTION_NAMES_MAX).collect();
    facts.headers = content.headers;
    facts.markers = content.markers;
    facts.content_names_truncated = content.truncated;
    facts
}

/// One reference from a document or stylesheet.
#[derive(Clone)]
struct Ref {
    /// The reference as written.
    raw: String,
    /// local (a path in the tree), external (a URL),
    /// data (a data: URI), or fragment.
    kind: &'static str,
    /// The tree-relative path a local reference
    /// resolves to, when it resolves.
    resolved: Option<String>,
}

/// Classify a reference as written.
fn ref_kind(raw: &str) -> &'static str {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("//") {
        "external"
    } else if lower.starts_with("data:") {
        "data"
    } else if raw.starts_with('#') {
        "fragment"
    } else {
        "local"
    }
}

/// Resolve a local reference against the directory of
/// the referencing file (both tree-relative, `/`
/// form). Returns the normalised tree-relative path,
/// or None when the reference escapes the tree.
fn resolve_ref(from_rel: &str, raw: &str) -> Option<String> {
    let path = raw.split(['?', '#']).next().unwrap_or("");
    if path.is_empty() {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    if !path.starts_with('/')
        && let Some((dir, _)) = from_rel.rsplit_once('/')
    {
        parts.extend(dir.split('/'));
    }
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            segment => parts.push(segment),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Parse the attributes of one tag's source (the text
/// between the tag name and `>`). Names are
/// lowercased; values are unquoted as written.
fn parse_attrs(tag: &str) -> BTreeMap<String, String> {
    let bytes = tag.as_bytes();
    let mut attrs = BTreeMap::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = tag[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let value_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = tag[value_start..i].to_string();
                i = (i + 1).min(bytes.len());
            } else {
                let value_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = tag[value_start..i].to_string();
            }
        }
        if !name.is_empty() {
            attrs.insert(name, value);
        }
    }
    attrs
}

/// Facts from one HTML document.
#[derive(Default)]
struct HtmlFacts {
    title: Option<String>,
    external_scripts: Vec<Ref>,
    inline_scripts: Vec<JsFacts>,
    inline_script_bytes: u64,
    stylesheets: Vec<Ref>,
    media_refs: Vec<(String, Ref)>,
    other_refs: Vec<Ref>,
}

/// Scan one HTML document's tags. Tag and attribute
/// names match case-insensitively; `<script>` bodies
/// are captured raw up to `</script`.
fn html_facts(text: &str, from_rel: &str, tree: &std::collections::BTreeSet<String>) -> HtmlFacts {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut facts = HtmlFacts::default();
    let make_ref = |raw: &str| -> Ref {
        let kind = ref_kind(raw);
        let resolved = if kind == "local" {
            resolve_ref(from_rel, raw).filter(|path| tree.contains(path))
        } else {
            None
        };
        Ref {
            raw: raw.to_string(),
            kind,
            resolved,
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        let Some(open) = lower[i..].find('<') else {
            break;
        };
        let open = i + open;
        let name_start = open + 1;
        if name_start >= bytes.len() || !bytes[name_start].is_ascii_alphabetic() {
            i = name_start;
            continue;
        }
        let mut name_end = name_start;
        while name_end < bytes.len()
            && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'-')
        {
            name_end += 1;
        }
        let tag_name = &lower[name_start..name_end];
        // Find the tag's closing `>`, honouring quotes.
        let mut j = name_end;
        let mut quote = 0_u8;
        while j < bytes.len() {
            if quote != 0 {
                if bytes[j] == quote {
                    quote = 0;
                }
            } else if bytes[j] == b'"' || bytes[j] == b'\'' {
                quote = bytes[j];
            } else if bytes[j] == b'>' {
                break;
            }
            j += 1;
        }
        let tag_source = &text[name_end..j.min(bytes.len())];
        let attrs = parse_attrs(tag_source);
        match tag_name {
            "script" => {
                if let Some(src) = attrs.get("src") {
                    let r = make_ref(src);
                    facts.external_scripts.push(r);
                    i = (j + 1).min(bytes.len());
                } else {
                    let body_start = (j + 1).min(bytes.len());
                    let close = lower[body_start..]
                        .find("</script")
                        .map(|at| body_start + at)
                        .unwrap_or(bytes.len());
                    let body = &text[body_start..close];
                    facts.inline_script_bytes += body.len() as u64;
                    facts.inline_scripts.push(js_facts(body));
                    i = close;
                }
                continue;
            }
            "link" => {
                if let Some(href) = attrs.get("href") {
                    let r = make_ref(href);
                    let rel = attrs.get("rel").map(|v| v.to_ascii_lowercase());
                    if rel.as_deref() == Some("stylesheet") {
                        facts.stylesheets.push(r);
                    } else {
                        facts.other_refs.push(r);
                    }
                }
            }
            "img" | "audio" | "video" | "source" | "iframe" | "embed" => {
                for attr in ["src", "poster"] {
                    if let Some(value) = attrs.get(attr) {
                        let r = make_ref(value);
                        facts.media_refs.push((tag_name.to_string(), r));
                    }
                }
            }
            "title" => {
                let body_start = (j + 1).min(bytes.len());
                if let Some(at) = lower[body_start..].find("</title") {
                    let title = text[body_start..body_start + at].trim();
                    if !title.is_empty() {
                        facts.title = Some(title.chars().take(200).collect());
                    }
                }
            }
            _ => {}
        }
        i = (j + 1).min(bytes.len());
    }
    facts
}

/// The `url(...)` and `@import` references of one
/// stylesheet, in order.
fn css_refs(text: &str, from_rel: &str, tree: &std::collections::BTreeSet<String>) -> Vec<Ref> {
    let lower = text.to_ascii_lowercase();
    let mut refs = Vec::new();
    let mut push = |raw: &str| {
        let kind = ref_kind(raw);
        let resolved = if kind == "local" {
            resolve_ref(from_rel, raw).filter(|path| tree.contains(path))
        } else {
            None
        };
        refs.push(Ref {
            raw: raw.to_string(),
            kind,
            resolved,
        });
    };
    let mut i = 0;
    while let Some(at) = lower[i..].find("url(") {
        let start = i + at + 4;
        let Some(end) = lower[start..].find(')') else {
            break;
        };
        let raw = text[start..start + end]
            .trim()
            .trim_matches(|c| c == '"' || c == '\'');
        if !raw.is_empty() {
            push(raw);
        }
        i = start + end + 1;
    }
    let mut i = 0;
    while let Some(at) = lower[i..].find("@import") {
        let start = i + at + "@import".len();
        let rest = text[start..].trim_start();
        if let Some(stripped) = rest.strip_prefix('"').or_else(|| rest.strip_prefix('\'')) {
            let quote = rest.as_bytes()[0];
            if let Some(end) = stripped.find(quote as char) {
                push(&stripped[..end]);
            }
        }
        i = start + 1;
    }
    refs
}

/// An export signature found in the tree: the engine
/// whose web export this is, and the evidence.
struct Signature {
    engine: &'static str,
    evidence: String,
}

/// Name-level export markers in one file's path.
fn name_signature(rel: &str) -> Option<Signature> {
    let lower = rel.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    if base.starts_with("phaser") && base.ends_with(".js") {
        return Some(Signature {
            engine: "phaser",
            evidence: format!("Phaser runtime file '{rel}'"),
        });
    }
    if base.starts_with("rpg_") && base.ends_with(".js") {
        return Some(Signature {
            engine: "rpgmaker",
            evidence: format!("RPG Maker MV/MZ runtime file '{rel}'"),
        });
    }
    if base == "c2runtime.js" || base == "c3runtime.js" {
        return Some(Signature {
            engine: "construct",
            evidence: format!("Construct runtime file '{rel}'"),
        });
    }
    if base.contains("unityloader") && base.ends_with(".js") {
        return Some(Signature {
            engine: "unity-webgl",
            evidence: format!("Unity WebGL loader file '{rel}'"),
        });
    }
    if lower.split('/').any(|segment| segment == "tyrano") {
        return Some(Signature {
            engine: "tyrano",
            evidence: format!("tyrano/ framework path at '{rel}'"),
        });
    }
    None
}

/// Content-level export signatures over the tree's
/// scripts and documents. `scripts` are (path, text)
/// pairs — full text, or the sniff head for oversized
/// files; `documents` are (path, text) pairs.
fn content_signatures(
    scripts: &[(String, String)],
    documents: &[(String, String)],
) -> Vec<Signature> {
    let mut signatures: Vec<Signature> = Vec::new();
    let mut offer = |engine: &'static str, evidence: String| {
        if !signatures.iter().any(|s| s.engine == engine) {
            signatures.push(Signature { engine, evidence });
        }
    };
    for (path, text) in scripts {
        let phaser = count_occurrences(text, "Phaser");
        if phaser >= 3 {
            offer(
                "phaser",
                format!("script '{path}' carries the Phaser namespace token {phaser} times"),
            );
        }
        if text.contains("createUnityInstance") || text.contains("UnityLoader") {
            offer(
                "unity-webgl",
                format!("script '{path}' calls the Unity WebGL loader"),
            );
        }
        if text.contains("$dataActors")
            || text.contains("RPG Maker MZ")
            || text.contains("RPG Maker MV")
        {
            offer(
                "rpgmaker",
                format!("script '{path}' carries RPG Maker data globals"),
            );
        }
        if text.contains("window.storyFormat") {
            offer(
                "twine",
                format!("script '{path}' carries the Twine story-format global"),
            );
        }
    }
    for (path, text) in documents {
        let lower = text.to_ascii_lowercase();
        if lower.contains("<tw-storydata") || lower.contains("<tw-passage") {
            offer(
                "twine",
                format!("document '{path}' is a Twine story file (tw-storydata element)"),
            );
        }
        if lower.contains("id=\"phaser") || lower.contains("id='phaser") {
            offer(
                "phaser",
                format!("document '{path}' hooks a Phaser container element"),
            );
        }
    }
    signatures
}

/// Whether a script's shape is a minified-style blob
/// (structure cannot be evidenced from it).
fn bundle_shaped(bytes: u64, text: &str) -> bool {
    if bytes < BUNDLE_BYTES_MIN {
        return false;
    }
    text.lines().map(|line| line.len()).max().unwrap_or(0) > BUNDLE_LINE_MAX
}

/// JSON for one reference.
fn ref_json(reference: &Ref) -> Value {
    json!({
        "kind": reference.kind,
        "raw": reference.raw,
        "resolved": reference.resolved,
    })
}

/// Census a hand-written HTML/CSS/JavaScript game
/// tree (or one HTML document): classification,
/// entry documents, script inventory with content
/// structure, and style inventory. See the module
/// doc for the classification discipline and the
/// honesty limits.
pub fn census_web_tree(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat web target {}: {error}", target.display()),
        )
    })?;
    let mut unknowns: Vec<(String, String)> = Vec::new();

    // The walked file set (relative paths in `/`
    // form). A file target censuses its document
    // alone: references are reported, not resolved
    // into a tree that was not walked.
    let (walked, single_document) = if metadata.is_dir() {
        let walk = walk_tree(&target);
        if walk.capped {
            unknowns.push((
                "walk coverage".to_string(),
                format!(
                    "the tree walk stopped at a bound (GAME_WALK_FILES_MAX {GAME_WALK_FILES_MAX} files / depth {GAME_WALK_DEPTH_MAX}); counts are a floor, not a total"
                ),
            ));
        }
        if walk.unreadable > 0 {
            unknowns.push((
                "unreadable entries".to_string(),
                format!(
                    "{} directory entries could not be read and are uncounted",
                    walk.unreadable
                ),
            ));
        }
        (walk.files, None)
    } else {
        let name = target
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ext = extension_of(&name);
        let file = WalkedFile {
            bytes: metadata.len(),
            ext,
            rel: name.clone(),
        };
        (vec![file], Some(name))
    };
    let tree: std::collections::BTreeSet<String> =
        walked.iter().map(|file| file.rel.clone()).collect();
    let total_files = walked.len();
    let total_bytes: u64 = walked.iter().map(|file| file.bytes).sum();

    // Read the text files (documents, scripts,
    // styles), bounded; oversized scripts keep a
    // sniff head for the signature scan.
    let mut documents: Vec<(String, String)> = Vec::new();
    let mut scripts: Vec<(WalkedFile, Option<String>, Option<String>)> = Vec::new();
    let mut styles: Vec<(WalkedFile, Option<String>)> = Vec::new();
    for file in &walked {
        let path = if single_document.is_some() {
            target.clone()
        } else {
            target.join(&file.rel)
        };
        match file.ext.as_str() {
            "html" | "htm" => {
                if file.bytes > WEB_TEXT_BYTES_MAX {
                    unknowns.push((
                        "document too large".to_string(),
                        format!(
                            "'{}' exceeds the {WEB_TEXT_BYTES_MAX}-byte text bound and is inventoried, not scanned",
                            file.rel
                        ),
                    ));
                } else if let Some(bytes) = read_file(&path) {
                    documents.push((
                        file.rel.clone(),
                        String::from_utf8_lossy(&bytes).into_owned(),
                    ));
                }
            }
            "js" | "mjs" => {
                if file.bytes > WEB_TEXT_BYTES_MAX {
                    let head = read_head(&path, WEB_SNIFF_BYTES)
                        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
                    scripts.push((
                        WalkedFile {
                            bytes: file.bytes,
                            ext: file.ext.clone(),
                            rel: file.rel.clone(),
                        },
                        None,
                        head,
                    ));
                } else if let Some(bytes) = read_file(&path) {
                    scripts.push((
                        WalkedFile {
                            bytes: file.bytes,
                            ext: file.ext.clone(),
                            rel: file.rel.clone(),
                        },
                        Some(String::from_utf8_lossy(&bytes).into_owned()),
                        None,
                    ));
                }
            }
            "css" => {
                let text = if file.bytes <= WEB_TEXT_BYTES_MAX {
                    read_file(&path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                } else {
                    None
                };
                styles.push((
                    WalkedFile {
                        bytes: file.bytes,
                        ext: file.ext.clone(),
                        rel: file.rel.clone(),
                    },
                    text,
                ));
            }
            _ => {}
        }
    }

    // Classification: name signatures, then content
    // signatures, then the hand-written structure
    // test. Fail-closed throughout (module doc).
    let mut signatures: Vec<Signature> = Vec::new();
    for file in &walked {
        if let Some(signature) = name_signature(&file.rel)
            && !signatures.iter().any(|s| s.engine == signature.engine)
        {
            signatures.push(signature);
        }
        if file.ext == "wasm" {
            signatures.push(Signature {
                engine: "wasm-runtime",
                evidence: format!("WebAssembly payload '{}' (an engine web export)", file.rel),
            });
        }
    }
    let script_texts: Vec<(String, String)> = scripts
        .iter()
        .map(|(file, full, head)| {
            (
                file.rel.clone(),
                full.clone().or_else(|| head.clone()).unwrap_or_default(),
            )
        })
        .collect();
    for signature in content_signatures(&script_texts, &documents) {
        if !signatures.iter().any(|s| s.engine == signature.engine) {
            signatures.push(signature);
        }
    }

    // Document facts (also feeds the referenced set).
    let mut document_rows: Vec<Value> = Vec::new();
    let mut referenced: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut any_inline_structure = false;
    for (rel, text) in &documents {
        let facts = html_facts(text, rel, &tree);
        for reference in facts
            .external_scripts
            .iter()
            .chain(facts.stylesheets.iter())
            .chain(facts.media_refs.iter().map(|(_, r)| r))
        {
            if let Some(resolved) = &reference.resolved {
                referenced.insert(resolved.clone());
            }
        }
        if facts
            .inline_scripts
            .iter()
            .any(|facts| !facts.function_names.is_empty() || facts.templates > 0)
        {
            any_inline_structure = true;
        }
        document_rows.push(json!({
            "bytes": walked.iter().find(|f| &f.rel == rel).map(|f| f.bytes).unwrap_or(0),
            "external_scripts": facts.external_scripts.iter().map(ref_json).collect::<Vec<_>>(),
            "inline_functions": facts.inline_scripts.iter().map(|f| f.functions_total).sum::<u64>(),
            "inline_script_bytes": facts.inline_script_bytes,
            "inline_scripts": facts.inline_scripts.len(),
            "media_refs": facts.media_refs.iter().map(|(tag, r)| {
                let mut row = ref_json(r);
                row["tag"] = json!(tag);
                row
            }).collect::<Vec<_>>(),
            "other_refs": facts.other_refs.iter().map(ref_json).collect::<Vec<_>>(),
            "path": rel,
            "stylesheets": facts.stylesheets.iter().map(ref_json).collect::<Vec<_>>(),
            "title": facts.title,
        }));
    }

    // Script facts.
    let mut script_rows: Vec<Value> = Vec::new();
    let mut merged_headers: BTreeMap<String, u64> = BTreeMap::new();
    let mut merged_markers: BTreeMap<String, u64> = BTreeMap::new();
    let mut any_script_structure = any_inline_structure;
    let mut every_script_bundle = !scripts.is_empty();
    for (file, full, head) in &scripts {
        let path = if single_document.is_some() {
            target.clone()
        } else {
            target.join(&file.rel)
        };
        let sha256 = stream_sha256(&path);
        let (status, facts) = match full {
            Some(text) => ("parsed", Some(js_facts(text))),
            None => ("too_large", None),
        };
        let shape_text = full.as_deref().or(head.as_deref()).unwrap_or("");
        if !bundle_shaped(file.bytes, shape_text) {
            every_script_bundle = false;
        }
        if let Some(facts) = &facts {
            if !facts.function_names.is_empty() || facts.templates > 0 {
                any_script_structure = true;
            }
            for (name, count) in &facts.headers {
                *merged_headers.entry(name.clone()).or_insert(0) += count;
            }
            for (name, count) in &facts.markers {
                *merged_markers.entry(name.clone()).or_insert(0) += count;
            }
            if facts.content_names_truncated {
                unknowns.push((
                    "content names".to_string(),
                    format!(
                        "'{}' carries more than {CONTENT_NAMES_MAX} distinct section/marker names; the census counts the first {CONTENT_NAMES_MAX} of each",
                        file.rel
                    ),
                ));
            }
        }
        script_rows.push(json!({
            "bytes": file.bytes,
            "functions": facts.as_ref().map(|facts| json!({
                "named": facts.function_names_total,
                "names": facts.function_names,
                "total": facts.functions_total,
            })),
            "markers": facts.as_ref().map(|facts| json!(facts.markers)),
            "path": file.rel,
            "referenced_by_document": referenced.contains(&file.rel),
            "section_headers": facts.as_ref().map(|facts| json!(facts.headers)),
            "sha256": sha256,
            "status": status,
            "strings": facts.as_ref().map(|facts| json!({
                "chars": facts.string_chars,
                "count": facts.strings,
            })),
            "templates": facts.as_ref().map(|facts| json!({
                "chars": facts.template_chars,
                "count": facts.templates,
            })),
        }));
    }

    // Style facts.
    let mut style_rows: Vec<Value> = Vec::new();
    for (file, text) in &styles {
        let path = if single_document.is_some() {
            target.clone()
        } else {
            target.join(&file.rel)
        };
        let refs = text
            .as_ref()
            .map(|text| css_refs(text, &file.rel, &tree))
            .unwrap_or_default();
        style_rows.push(json!({
            "bytes": file.bytes,
            "path": file.rel,
            "refs": refs.iter().map(ref_json).collect::<Vec<_>>(),
            "sha256": stream_sha256(&path),
            "status": if text.is_some() { "parsed" } else { "too_large" },
        }));
    }

    document_rows.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    script_rows.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    style_rows.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));

    // A specific engine's signature outranks the
    // generic wasm-runtime one in the evidence order
    // (the sort is stable, so specific signatures
    // keep their relative order).
    signatures.sort_by_key(|signature| signature.engine == "wasm-runtime");

    let has_scripts = !scripts.is_empty()
        || document_rows
            .iter()
            .any(|row| row["inline_scripts"].as_u64().unwrap_or(0) > 0);
    let (kind, engine, mut classification_evidence): (&str, Option<&str>, Vec<String>) =
        if documents.is_empty() {
            (
                "not-web",
                None,
                vec!["no HTML document in the tree".to_string()],
            )
        } else if !signatures.is_empty() {
            (
                "export",
                Some(signatures[0].engine),
                signatures
                    .iter()
                    .map(|signature| signature.evidence.clone())
                    .collect(),
            )
        } else if !has_scripts {
            (
                "unclassified",
                None,
                vec!["HTML documents but no scripts, inline or external".to_string()],
            )
        } else if !any_script_structure {
            (
                "unclassified",
                None,
                vec![
                    "no script carries evidencable structure (named functions or template literals)"
                        .to_string(),
                ],
            )
        } else if every_script_bundle {
            (
                "unclassified",
                None,
                vec![
                    "every script is a bundle-shaped blob; hand-written structure cannot be evidenced"
                        .to_string(),
                ],
            )
        } else {
            (
                "handwritten",
                Some("html-js"),
                vec![
                    format!(
                        "{} HTML document(s), {} loose script(s), no engine export signature in names or content",
                        document_rows.len(),
                        script_rows.len()
                    ),
                    "scripts carry named functions or template literals (hand-written structure)"
                        .to_string(),
                ],
            )
        };
    if kind == "export" {
        classification_evidence.push(
            "an export-shaped tree is classified by its engine, not as hand-written".to_string(),
        );
    }

    let n_documents = document_rows.len();
    let n_scripts = script_rows.len();
    let n_styles = style_rows.len();
    let scripts_bytes_total: u64 = script_rows
        .iter()
        .map(|row| row["bytes"].as_u64().unwrap_or(0))
        .sum();
    let classification = json!({
        "engine": engine,
        "evidence": classification_evidence,
        "kind": kind,
    });
    let entries = json!({
        "documents": document_rows,
        "scripts": script_rows,
        "styles": style_rows,
    });
    let document = json!({
        "classification": classification,
        "entries": entries,
    });

    // Retention: file targets bind to their subject;
    // directory targets bind to the document's own
    // hash (the census_game_tree shape).
    let (digest, retention_note) = if single_document.is_some() {
        match subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
            Ok(subject) => {
                let sha = subject.sha256.clone();
                match proof::retain_export(config, &sha, "web_census", &document) {
                    Ok(digest) => (Some(digest), None),
                    Err(error) => (None, Some(error.message)),
                }
            }
            Err(error) => (None, Some(error.message)),
        }
    } else {
        let canonical = serde_json::to_string(&document).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(canonical.as_bytes());
        let key = hex_bytes(&hasher.finalize());
        match proof::retain_export(config, &key, "web_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        }
    };
    if let Some(note) = retention_note {
        unknowns.push((
            "retention".to_string(),
            format!("manifest retention failed ({note}); the census facts stand, but no proof can bind this run"),
        ));
    }
    if single_document.is_some() {
        unknowns.push((
            "file target".to_string(),
            "a file target censuses its document alone; references are reported but resolve only within a walked tree".to_string(),
        ));
    }
    unknowns.push((
        "dynamic loading".to_string(),
        "scripts a page loads dynamically (a module registry fetching files by name at runtime) are inventoried as files; their loading edge is not traced".to_string(),
    ));
    unknowns.push((
        "script reader".to_string(),
        "the JavaScript reader is a lexer, not a parser: content structure is counted inside string literals only (comment mentions are not content), regex literals are separated by a previous-token heuristic, and template interpolations are scanned whole".to_string(),
    ));

    let mut evidence = Evidence::new("census_web_tree", "web");
    if single_document.is_some()
        && let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX)
    {
        evidence.subject = Some(subject);
    }
    evidence.add_finding(Finding::new(
        "web_census",
        Confidence::Observed,
        json!({
            "classification": classification,
            "content_blocks": merged_headers.values().sum::<u64>(),
            "content_markers": merged_markers.values().sum::<u64>(),
            "documents": n_documents,
            "export_digest": digest,
            "files": total_files,
            "files_bytes": total_bytes,
            "scripts": n_scripts,
            "scripts_bytes": scripts_bytes_total,
            "styles": n_styles,
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({
            "documents": document["entries"]["documents"].clone(),
            "returned": document_rows_len(&document),
            "scripts": document["entries"]["scripts"].clone(),
            "styles": document["entries"]["styles"].clone(),
        }),
    ));
    for (aspect, reason) in unknowns {
        evidence.add_unknown(aspect, reason);
    }
    Ok(evidence.to_value())
}

/// Total entry rows in a census document.
fn document_rows_len(document: &Value) -> usize {
    ["documents", "scripts", "styles"]
        .iter()
        .map(|key| {
            document["entries"][key]
                .as_array()
                .map(|rows| rows.len())
                .unwrap_or(0)
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::Config;
    use std::fs;
    use std::path::PathBuf;

    fn run_web(
        test_name: &str,
        files: &[(&str, Vec<u8>)],
    ) -> (PathBuf, std::result::Result<Value, FathomError>) {
        let root = std::env::temp_dir().join(format!(
            "fathom-web-test-{}-{test_name}",
            std::process::id()
        ));
        let game = root.join("game");
        fs::create_dir_all(&game).unwrap();
        for (name, bytes) in files {
            let path = game.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, bytes).unwrap();
        }
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": game.display().to_string()});
        let result = census_web_tree(&Registry::new(), &config, &args);
        (root, result)
    }

    fn finding<'a>(value: &'a Value, kind: &str) -> &'a Value {
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == kind)
            .unwrap_or_else(|| panic!("no finding of kind {kind}"))
    }

    fn census_of(value: &Value) -> Value {
        finding(value, "web_census")["facts"].clone()
    }

    fn entries_of(value: &Value) -> Value {
        finding(value, "entries")["facts"].clone()
    }

    fn script_row(value: &Value, path: &str) -> Value {
        entries_of(value)["scripts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["path"] == path)
            .unwrap_or_else(|| panic!("no script row for {path}"))
            .clone()
    }

    const INDEX_HTML: &[u8] = br#"<!DOCTYPE html>
<html><head><title>Fixture Game</title>
<link rel="stylesheet" href="style.css">
<script src="app.js"></script>
<script>function boot() { return 1; }</script>
</head><body>
<img src="pic.png">
<img src="missing.png">
</body></html>"#;

    const APP_JS: &[u8] = br##"function greet(name) { return "hi " + name; }
const load = () => { return 7; };
window.TEXT = `
### EINLEITUNG | id: a-01
Hello [frage] ready?
### EINLEITUNG | id: a-02
More [pause 2] text [frage] again?
### KERNPHASE | id: k-01
Deep [blitz] word
`;
// [frage] in a comment must not count
const plain = "no markers here";
"##;

    #[test]
    fn validation_handwritten_fixture_censuses_fully() {
        let (root, result) = run_web(
            "handwritten",
            &[
                ("index.html", INDEX_HTML.to_vec()),
                ("app.js", APP_JS.to_vec()),
                ("orphan.js", b"function orphan() { return 0; }".to_vec()),
                (
                    "style.css",
                    b"body { background: url(pic.png); }\n@import \"other.css\";\n".to_vec(),
                ),
                ("other.css", b"/* empty */".to_vec()),
                ("pic.png", vec![0x89, 0x50, 0x4E, 0x47]),
            ],
        );
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["classification"]["kind"], "handwritten");
        assert_eq!(census["classification"]["engine"], "html-js");
        assert_eq!(census["documents"], 1);
        assert_eq!(census["scripts"], 2);
        assert_eq!(census["styles"], 2);
        assert_eq!(census["content_blocks"], 3);
        assert_eq!(census["content_markers"], 4);

        let entries = entries_of(&value);
        let document = &entries["documents"][0];
        assert_eq!(document["title"], "Fixture Game");
        assert_eq!(document["external_scripts"][0]["resolved"], "app.js");
        assert_eq!(document["inline_scripts"], 1);
        assert_eq!(document["inline_functions"], 1);
        assert_eq!(document["stylesheets"][0]["resolved"], "style.css");
        let media = document["media_refs"].as_array().unwrap();
        assert_eq!(media.len(), 2);
        assert_eq!(media[0]["resolved"], "pic.png");
        assert!(media[1]["resolved"].is_null());

        let app = script_row(&value, "app.js");
        assert_eq!(app["referenced_by_document"], true);
        assert_eq!(app["status"], "parsed");
        assert_eq!(app["functions"]["total"], 2);
        assert_eq!(app["functions"]["named"], 2);
        assert_eq!(app["functions"]["names"], json!(["greet", "load"]));
        assert_eq!(app["templates"]["count"], 1);
        assert_eq!(app["section_headers"]["EINLEITUNG"], 2);
        assert_eq!(app["section_headers"]["KERNPHASE"], 1);
        assert_eq!(app["markers"]["frage"], 2);
        assert_eq!(app["markers"]["pause"], 1);
        assert_eq!(app["markers"]["blitz"], 1);

        let orphan = script_row(&value, "orphan.js");
        assert_eq!(orphan["referenced_by_document"], false);

        let style = &entries["styles"][0];
        assert_eq!(style["path"], "other.css");
        let styled = &entries["styles"][1];
        assert_eq!(styled["path"], "style.css");
        let refs = styled["refs"].as_array().unwrap();
        assert_eq!(refs.len(), 2);
        assert!(refs.iter().all(|r| r["resolved"].is_string()));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_twine_document_is_an_export() {
        let (root, result) = run_web(
            "twine",
            &[(
                "index.html",
                br#"<html><body><tw-storydata name="x" startnode="1"><tw-passage pid="1">Hi</tw-passage></tw-storydata></body></html>"#
                    .to_vec(),
            )],
        );
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["classification"]["kind"], "export");
        assert_eq!(census["classification"]["engine"], "twine");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_comment_mentions_are_not_content() {
        let (root, result) = run_web(
            "comments",
            &[
                (
                    "index.html",
                    br#"<html><head><script src="a.js"></script></head></html>"#.to_vec(),
                ),
                (
                    "a.js",
                    br#"// ### EINLEITUNG in a comment, [frage] too
/* ### KERNPHASE [blitz] */
function real() { return "clean"; }
"#
                    .to_vec(),
                ),
            ],
        );
        let value = result.unwrap();
        let row = script_row(&value, "a.js");
        assert_eq!(row["functions"]["total"], 1);
        assert_eq!(row["section_headers"], json!({}));
        assert_eq!(row["markers"], json!({}));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_phaser_bundle_is_an_export() {
        let (root, result) = run_web(
            "phaser",
            &[
                (
                    "index.html",
                    br#"<html><body><div id="phaser-container"></div><script src="dist/game.js"></script></body></html>"#
                        .to_vec(),
                ),
                (
                    "dist/game.js",
                    br#"var Phaser = { Game: function() {} };
var banner = "Phaser Phaser Phaser";
new Phaser.Game({});
"#
                    .to_vec(),
                ),
            ],
        );
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["classification"]["kind"], "export");
        assert_eq!(census["classification"]["engine"], "phaser");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_rpgmaker_runtime_names_are_an_export() {
        let (root, result) = run_web(
            "rpgmaker",
            &[
                (
                    "index.html",
                    br#"<html><head><script src="js/rpg_core.js"></script></head></html>"#.to_vec(),
                ),
                (
                    "js/rpg_core.js",
                    b"function DataManager() { return 1; }".to_vec(),
                ),
            ],
        );
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["classification"]["kind"], "export");
        assert_eq!(census["classification"]["engine"], "rpgmaker");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_unity_webgl_is_an_export() {
        let (root, result) = run_web(
            "unity",
            &[
                (
                    "index.html",
                    br#"<html><head><script src="Build/loader.js"></script></head></html>"#
                        .to_vec(),
                ),
                (
                    "Build/loader.js",
                    b"function boot() { createUnityInstance(canvas, {}); }".to_vec(),
                ),
                ("Build/game.wasm", vec![0x00, 0x61, 0x73, 0x6D]),
            ],
        );
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["classification"]["kind"], "export");
        assert_eq!(census["classification"]["engine"], "unity-webgl");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_bundle_only_tree_is_unclassified() {
        let blob = format!("var a='{}';function hidden(){{}}", "x".repeat(60_000));
        let (root, result) = run_web(
            "bundle",
            &[
                (
                    "index.html",
                    br#"<html><head><script src="game.js"></script></head></html>"#.to_vec(),
                ),
                ("game.js", blob.into_bytes()),
            ],
        );
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["classification"]["kind"], "unclassified");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_documents_without_scripts_are_unclassified() {
        let (root, result) = run_web(
            "noscript",
            &[(
                "index.html",
                br#"<html><body><img src="pic.png"></body></html>"#.to_vec(),
            )],
        );
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["classification"]["kind"], "unclassified");
        fs::remove_dir_all(&root).ok();
    }
}
