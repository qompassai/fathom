//! Godot save/state reader (`decode_godot_save`): reads the
//! save-shaped artefacts the Godot census found in the wild, as a
//! typed JSON document per file. Built from the Godot 4.7.1 engine
//! sources of record (fetched into the lane seat: `config_file.cpp`,
//! `variant_parser.cpp`, `resource_format_binary.cpp`,
//! `file_access_compressed.cpp`, `json.cpp`) and from the vanguard
//! game's own decompiled `Features/SaveManager.gd`, which proves
//! the runtime save format: one JSON document per line in
//! `user://globals.save` and `user://<name>.save`, plus a
//! hex-encoded JSON export string (`SaveDataToString` /
//! `LoadFromString`).
//!
//! Families read:
//! - `.save` JSON-lines saves (and the hex-encoded JSON export
//!   form of the same documents);
//! - `.json` documents (the game-data JSON the census found in
//!   the vanguard tree and in other titles' loose state files);
//! - ConfigFile text: `.cfg` files and `project.godot` —
//!   sections of `key = <Variant text>` lines;
//! - `.tres` text resources: section headers plus property lines
//!   whose values are parsed by a Variant *text* parser
//!   (`variant_parser.cpp` grammar: scalars native; constructors
//!   and non-string-keyed dictionaries as `{"$t": Type, "$v": …}`);
//! - `.res` / `.scn` binary resources, plain (`RSRC`) or
//!   compressed (`RSCC`, FileAccessCompressed block table;
//!   compression modes FASTLZ / DEFLATE / ZSTD / GZIP read,
//!   BROTLI named-refused): header, string table, external and
//!   internal resource tables, and every internal resource's
//!   properties in the `parse_variant` dialect (its own type-id
//!   enum — never the marshalls enum). Objects decode
//!   structurally (external/internal resource references by
//!   index or path) and are never instantiated.
//!
//! Honesty contract: nothing is executed and no object is
//! instantiated. A file this reader cannot read is a named
//! per-file failure in the coverage ledger, never a silent skip.
//! Encrypted saves (census: zero in the vanguard population) and
//! binary Variant streams (`store_var` / `var_to_bytes`; census:
//! zero shipped) are detected by shape and refused by name —
//! they are not guessed at. The RE5 dispatcher is magic-only by
//! charter and is deliberately not taught these mostly
//! magic-less families; this is a separate reader tool.

use serde_json::{Map, Value, json};
use std::fs;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// Per-file read bound.
const READ_BYTES_MAX: u64 = 268_435_456;
/// Directory walk depth bound.
const WALK_DEPTH_MAX: usize = 32;
/// Files walked per call bound.
const FILES_MAX: usize = 100_000;
/// Serialized document bytes carried inline per file; beyond
/// this the document is counted and summarised, not carried.
const DOC_INLINE_BYTES_MAX: usize = 65_536;
/// Recursion depth bound for Variant text and binary values.
const VALUE_DEPTH_MAX: usize = 128;
/// Element bound for any single array/dictionary/packed array.
const VALUE_ELEMENTS_MAX: usize = 1_000_000;

// ---------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------

/// One walked file's outcome.
struct FileOutcome {
    path: String,
    family: String,
    status: &'static str,
    bytes: u64,
    sha256: Option<String>,
    detail: Value,
    document: Option<Value>,
    error: Option<String>,
}

fn outcome_failed(
    path: String,
    family: &str,
    bytes: u64,
    sha: Option<String>,
    err: String,
) -> FileOutcome {
    FileOutcome {
        path,
        family: family.to_string(),
        status: "failed",
        bytes,
        sha256: sha,
        detail: Value::Null,
        document: None,
        error: Some(err),
    }
}

/// Read one file (or every save-shaped file under a directory)
/// and return the evidence document.
pub fn decode_godot_save(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let mut files: Vec<PathBuf> = Vec::new();
    if target.is_dir() {
        walk(&target, &target, 0, &mut files)?;
    } else if target.is_file() {
        files.push(target.clone());
    } else {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "target must be a Godot save file or a directory tree containing them",
        ));
    }
    files.sort();

    let mut outcomes: Vec<FileOutcome> = Vec::new();
    for path in &files {
        outcomes.push(read_one(&target, path));
    }

    let mut family_counts: Map<String, Value> = Map::new();
    let mut parsed = 0u64;
    let mut failed = 0u64;
    let mut inventoried = 0u64;
    for o in &outcomes {
        let key = format!("{}:{}", o.family, o.status);
        let cur = family_counts.get(&key).and_then(Value::as_u64).unwrap_or(0);
        family_counts.insert(key, json!(cur + 1));
        match o.status {
            "parsed" => parsed += 1,
            "failed" => failed += 1,
            _ => inventoried += 1,
        }
    }

    let rows: Vec<Value> = outcomes
        .iter()
        .map(|o| {
            let mut row = json!({
                "path": o.path,
                "family": o.family,
                "status": o.status,
                "bytes": o.bytes,
                "sha256": o.sha256,
                "detail": o.detail,
            });
            if let Some(doc) = &o.document {
                let serialized = doc.to_string();
                if serialized.len() <= DOC_INLINE_BYTES_MAX {
                    row["document"] = doc.clone();
                } else {
                    row["document"] = Value::Null;
                    row["document_inline"] = json!(false);
                    row["document_bytes"] = json!(serialized.len());
                }
            }
            if let Some(err) = &o.error {
                row["error"] = json!(err);
            }
            row
        })
        .collect();

    let walked = outcomes.len() as u64;
    let facts = json!({
        "target": target.display().to_string(),
        "files_walked": walked,
        "parsed": parsed,
        "failed": failed,
        "inventoried_not_save_shaped": inventoried,
        "family_status_counts": Value::Object(family_counts),
        "files": rows,
    });

    let mut evidence = Evidence::new("decode_godot_save", "godot");
    evidence.add_finding(
        Finding::new("godot_save_read", Confidence::Observed, facts)
            .with_limitation(
                "encrypted saves and binary Variant (store_var) streams are detected and \
                 refused by name: the vanguard census found zero of either, and no format \
                 is invented for a shape not in evidence",
            )
            .with_limitation(
                "binary-resource objects decode structurally as resource references; \
                 no Godot object is instantiated and nothing is executed",
            )
            .with_limitation(
                "documents larger than the inline bound are counted and summarised in \
                 the per-file detail, not carried inline",
            ),
    );
    evidence.coverage.examined = walked;
    evidence.coverage.total = walked;
    evidence.coverage.exhaustive = true;
    Ok(evidence.to_value())
}

fn walk(root: &Path, dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<(), FathomError> {
    if depth > WALK_DEPTH_MAX {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "directory walk depth bound exceeded",
        ));
    }
    let entries = fs::read_dir(dir).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot list {}: {e}", dir.display()),
        )
    })?;
    for entry in entries {
        let entry =
            entry.map_err(|e| FathomError::new(ErrorCode::TargetUnavailable, e.to_string()))?;
        let path = entry.path();
        let _ = root;
        if path.is_dir() {
            walk(root, &path, depth + 1, out)?;
        } else if path.is_file() {
            if out.len() >= FILES_MAX {
                return Err(FathomError::new(
                    ErrorCode::InvalidRequest,
                    "file count bound exceeded",
                ));
            }
            out.push(path);
        }
    }
    Ok(())
}

fn read_one(root: &Path, path: &Path) -> FileOutcome {
    let rel = path
        .strip_prefix(root)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| path.display().to_string());
    let display = if root.is_dir() {
        rel
    } else {
        path.display().to_string()
    };
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return outcome_failed(display, "unknown", 0, None, e.to_string()),
    };
    let bytes_len = meta.len();
    if bytes_len > READ_BYTES_MAX {
        return outcome_failed(
            display,
            "unknown",
            bytes_len,
            None,
            format!("file exceeds the {READ_BYTES_MAX}-byte read bound"),
        );
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => return outcome_failed(display, "unknown", bytes_len, None, e.to_string()),
    };
    let sha = sha256_hex(&bytes);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    let (family, result): (&str, Result<(Value, Value), String>) =
        if bytes.starts_with(b"RSRC") || bytes.starts_with(b"RSCC") {
            (
                "binary_resource",
                parse_binary_resource(&bytes).map(|d| (binary_detail(&d.doc), d.doc)),
            )
        } else if ext == "res" || ext == "scn" {
            (
                "binary_resource",
                Err("binary resource without RSRC/RSCC magic".to_string()),
            )
        } else if ext == "save" {
            ("json_lines_save", parse_save_file(&bytes))
        } else if ext == "json" {
            ("json_document", parse_json_document(&bytes))
        } else if ext == "cfg" || name == "project.godot" {
            (
                "config_file",
                parse_config_text(&bytes).map(|d| (config_detail(&d), d)),
            )
        } else if ext == "tres" {
            (
                "text_resource",
                parse_text_resource(&bytes).map(|d| (text_resource_detail(&d), d)),
            )
        } else if ext == "tscn" {
            return FileOutcome {
                path: display,
                family: "text_scene".to_string(),
                status: "inventoried",
                bytes: bytes_len,
                sha256: Some(sha),
                detail: json!({
                    "reason": "text scenes are read by census_godot_project, not the save reader"
                }),
                document: None,
                error: None,
            };
        } else if ext == "dat" {
            (
                "binary_variant_or_encrypted",
                Err(
                    "refused by name: .dat state files are the binary Variant / encrypted \
                 family, which the vanguard census found zero of; no format is invented \
                 for a shape not in evidence"
                        .to_string(),
                ),
            )
        } else {
            return FileOutcome {
                path: display,
                family: "not_save_shaped".to_string(),
                status: "inventoried",
                bytes: bytes_len,
                sha256: Some(sha),
                detail: json!({"extension": ext}),
                document: None,
                error: None,
            };
        };

    match result {
        Ok((detail, doc)) => FileOutcome {
            path: display,
            family: family.to_string(),
            status: "parsed",
            bytes: bytes_len,
            sha256: Some(sha),
            detail,
            document: Some(doc),
            error: None,
        },
        Err(e) => outcome_failed(display, family, bytes_len, Some(sha), e),
    }
}

// ---------------------------------------------------------------------
// JSON families (.save lines, hex export, .json)
// ---------------------------------------------------------------------

fn parse_json_document(bytes: &[u8]) -> Result<(Value, Value), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_string())?;
    let value: Value = serde_json::from_str(text).map_err(|e| format!("JSON parse failed: {e}"))?;
    Ok((json!({"kind": type_name(&value)}), value))
}

fn parse_save_file(bytes: &[u8]) -> Result<(Value, Value), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        "save file is not UTF-8: binary Variant or encrypted saves are refused by name \
         (census: zero in the vanguard population)"
            .to_string()
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("save file is empty".to_string());
    }
    // Hex-encoded JSON export form (SaveDataToString).
    if trimmed.len() % 2 == 0
        && trimmed.len() >= 2
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let raw = hex_decode(trimmed)?;
        let inner = std::str::from_utf8(&raw)
            .map_err(|_| "hex export does not decode to UTF-8".to_string())?;
        let value: Value = serde_json::from_str(inner)
            .map_err(|e| format!("hex export JSON parse failed: {e}"))?;
        return Ok((
            json!({"form": "hex_encoded_json_export", "lines": 1}),
            value,
        ));
    }
    // JSON lines: SaveManager reads exactly one line per file,
    // but every non-empty line is parsed and accounted.
    let mut docs: Vec<Value> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|e| format!("JSON parse failed on line {}: {e}", i + 1))?;
        docs.push(value);
    }
    if docs.is_empty() {
        return Err("save file has no JSON lines".to_string());
    }
    let lines = docs.len();
    let doc = if lines == 1 {
        docs.into_iter().next().unwrap_or(Value::Null)
    } else {
        Value::Array(docs)
    };
    Ok((json!({"form": "json_lines", "lines": lines}), doc))
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16).ok_or("invalid hex digit")?;
        let lo = (b[i + 1] as char).to_digit(16).ok_or("invalid hex digit")?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Ok(out)
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

// ---------------------------------------------------------------------
// Variant text parser (variant_parser.cpp grammar, text resources
// and ConfigFile values)
// ---------------------------------------------------------------------

struct TextParser<'a> {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
    _src: std::marker::PhantomData<&'a ()>,
}

impl TextParser<'_> {
    fn new(text: &str) -> Self {
        TextParser {
            chars: text.chars().collect(),
            pos: 0,
            depth: 0,
            _src: std::marker::PhantomData,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c.is_whitespace() {
                self.pos += 1;
            } else if c == '#' || (c == '/' && self.chars.get(self.pos + 1) == Some(&'/')) {
                while let Some(c) = self.peek() {
                    if c == '\n' {
                        break;
                    }
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, want: char) -> Result<(), String> {
        self.skip_ws();
        if self.bump() == Some(want) {
            Ok(())
        } else {
            Err(format!("expected '{want}' at offset {}", self.pos))
        }
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        if self.depth > VALUE_DEPTH_MAX {
            return Err("value nesting exceeds the depth bound".to_string());
        }
        self.skip_ws();
        match self.peek() {
            None => Err("unexpected end of value".to_string()),
            Some('"') => Ok(Value::String(self.parse_string()?)),
            Some('&') => {
                self.bump();
                let s = self.parse_string()?;
                Ok(json!({"$t": "StringName", "$v": s}))
            }
            Some('^') => {
                self.bump();
                let s = self.parse_string()?;
                Ok(json!({"$t": "NodePath", "$v": s}))
            }
            Some('[') => {
                self.bump();
                self.depth += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_ws();
                    if self.peek() == Some(']') {
                        self.bump();
                        break;
                    }
                    if items.len() >= VALUE_ELEMENTS_MAX {
                        return Err("array exceeds the element bound".to_string());
                    }
                    items.push(self.parse_value()?);
                    self.skip_ws();
                    if self.peek() == Some(',') {
                        self.bump();
                    } else if self.peek() == Some(']') {
                        self.bump();
                        break;
                    } else {
                        return Err(format!("expected ',' or ']' at offset {}", self.pos));
                    }
                }
                self.depth -= 1;
                Ok(Value::Array(items))
            }
            Some('{') => {
                self.bump();
                self.depth += 1;
                let mut entries: Vec<(Value, Value)> = Vec::new();
                loop {
                    self.skip_ws();
                    if self.peek() == Some('}') {
                        self.bump();
                        break;
                    }
                    if entries.len() >= VALUE_ELEMENTS_MAX {
                        return Err("dictionary exceeds the element bound".to_string());
                    }
                    let key = self.parse_value()?;
                    self.expect(':')?;
                    let val = self.parse_value()?;
                    entries.push((key, val));
                    self.skip_ws();
                    if self.peek() == Some(',') {
                        self.bump();
                    } else if self.peek() == Some('}') {
                        self.bump();
                        break;
                    } else {
                        return Err(format!("expected ',' or '}}' at offset {}", self.pos));
                    }
                }
                self.depth -= 1;
                // StringName keys (&"id") count as string keys:
                // Godot dictionaries keyed by StringName are the
                // same map shape as string-keyed ones.
                let entries: Vec<(Value, Value)> = entries
                    .into_iter()
                    .map(|(k, v)| {
                        if let Some(s) = stringname_key(&k) {
                            (Value::String(s), v)
                        } else {
                            (k, v)
                        }
                    })
                    .collect();
                if entries.iter().all(|(k, _)| k.is_string()) {
                    let mut map = Map::new();
                    for (k, v) in entries {
                        map.insert(k.as_str().unwrap_or_default().to_string(), v);
                    }
                    Ok(Value::Object(map))
                } else {
                    let pairs: Vec<Value> =
                        entries.into_iter().map(|(k, v)| json!([k, v])).collect();
                    Ok(json!({"$t": "Dictionary", "$v": pairs}))
                }
            }
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                let ident = self.parse_ident();
                match ident.as_str() {
                    "true" => Ok(Value::Bool(true)),
                    "false" => Ok(Value::Bool(false)),
                    "null" | "nil" => Ok(Value::Null),
                    "inf" => Ok(json!({"$t": "float", "$v": "inf"})),
                    "inf_neg" => Ok(json!({"$t": "float", "$v": "-inf"})),
                    "nan" => Ok(json!({"$t": "float", "$v": "nan"})),
                    _ => {
                        self.skip_ws();
                        // Typed constructor: Array[Font](...),
                        // Dictionary[String, int](...).
                        let mut type_name = ident.clone();
                        if self.peek() == Some('[') {
                            let params = self.parse_type_params()?;
                            type_name = format!("{ident}[{params}]");
                            self.skip_ws();
                        }
                        if self.peek() == Some('(') {
                            self.bump();
                            self.depth += 1;
                            let mut args = Vec::new();
                            loop {
                                self.skip_ws();
                                if self.peek() == Some(')') {
                                    self.bump();
                                    break;
                                }
                                if args.len() >= VALUE_ELEMENTS_MAX {
                                    return Err("constructor exceeds the element bound".to_string());
                                }
                                args.push(self.parse_value()?);
                                self.skip_ws();
                                if self.peek() == Some(',') {
                                    self.bump();
                                } else if self.peek() == Some(')') {
                                    self.bump();
                                    break;
                                } else {
                                    return Err(format!(
                                        "expected ',' or ')' at offset {}",
                                        self.pos
                                    ));
                                }
                            }
                            self.depth -= 1;
                            Ok(json!({"$t": type_name, "$v": args}))
                        } else {
                            Ok(json!({"$t": "Name", "$v": ident}))
                        }
                    }
                }
            }
            Some(c) if c.is_ascii_digit() || c == '-' || c == '+' || c == '.' => {
                self.parse_number()
            }
            Some(c) => Err(format!("unexpected character '{c}' at offset {}", self.pos)),
        }
    }

    /// Parse a `[...]` type-parameter block after a constructor
    /// name, returning its inner text. Bracket-depth aware and
    /// string aware.
    fn parse_type_params(&mut self) -> Result<String, String> {
        if self.bump() != Some('[') {
            return Err(format!("expected '[' at offset {}", self.pos));
        }
        let mut depth = 1usize;
        let mut inner = String::new();
        let mut in_str = false;
        let mut escaped = false;
        loop {
            match self.bump() {
                None => return Err("unterminated type-parameter block".to_string()),
                Some(c) => {
                    if in_str {
                        inner.push(c);
                        if escaped {
                            escaped = false;
                        } else if c == '\\' {
                            escaped = true;
                        } else if c == '"' {
                            in_str = false;
                        }
                        continue;
                    }
                    match c {
                        '"' => {
                            in_str = true;
                            inner.push(c);
                        }
                        '[' => {
                            depth += 1;
                            inner.push(c);
                        }
                        ']' => {
                            depth -= 1;
                            if depth == 0 {
                                return Ok(inner.trim().to_string());
                            }
                            inner.push(c);
                        }
                        _ => inner.push(c),
                    }
                }
            }
        }
    }

    fn parse_ident(&mut self) -> String {
        let mut s = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == '_' {
                s.push(c);
                self.pos += 1;
            } else {
                break;
            }
        }
        s
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some('"') {
            return Err(format!("expected string at offset {}", self.pos));
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err("unterminated string".to_string()),
                Some('"') => return Ok(out),
                Some('\\') => match self.bump() {
                    None => return Err("unterminated escape".to_string()),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('\'') => out.push('\''),
                    Some('0') => out.push('\0'),
                    Some('b') => out.push('\u{8}'),
                    Some('f') => out.push('\u{c}'),
                    Some('u') => {
                        let mut code = 0u32;
                        for _ in 0..4 {
                            let c = self.bump().ok_or("truncated \\u escape")?;
                            code = code * 16 + c.to_digit(16).ok_or("invalid \\u escape digit")?;
                        }
                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    }
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                },
                Some(c) => out.push(c),
            }
        }
    }

    fn parse_number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.peek() == Some('-') || self.peek() == Some('+') {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.chars.get(self.pos) == Some(&'0')
            && (self.chars.get(self.pos + 1) == Some(&'x')
                || self.chars.get(self.pos + 1) == Some(&'X'))
        {
            self.pos += 2;
            let hex_start = self.pos;
            while let Some(c) = self.peek() {
                if c.is_ascii_hexdigit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let text: String = self.chars[hex_start..self.pos].iter().collect();
            let neg = start < hex_start && self.chars[start] == '-';
            let v =
                i64::from_str_radix(&text, 16).map_err(|_| "invalid hex integer".to_string())?;
            return Ok(json!(if neg { -v } else { v }));
        }
        while let Some(c) = self.peek() {
            match c {
                '0'..='9' => self.pos += 1,
                '.' => {
                    is_float = true;
                    self.pos += 1;
                }
                'e' | 'E' => {
                    is_float = true;
                    self.pos += 1;
                    if self.peek() == Some('-') || self.peek() == Some('+') {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
        let text: String = self.chars[start..self.pos].iter().collect();
        if text.is_empty() || text == "-" || text == "+" {
            return Err(format!("invalid number at offset {start}"));
        }
        if !is_float {
            if let Ok(v) = text.parse::<i64>() {
                return Ok(json!(v));
            }
        }
        text.parse::<f64>()
            .map(|v| json!(v))
            .map_err(|_| format!("invalid number '{text}'"))
    }
}

/// If a parsed key is a StringName wrapper, return its string.
fn stringname_key(k: &Value) -> Option<String> {
    let obj = k.as_object()?;
    if obj.get("$t").and_then(Value::as_str) == Some("StringName") {
        obj.get("$v").and_then(Value::as_str).map(str::to_string)
    } else {
        None
    }
}

/// Parse one standalone Variant text value; trailing content is
/// an error.
fn parse_variant_text(text: &str) -> Result<Value, String> {
    let mut p = TextParser::new(text);
    let v = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.chars.len() {
        return Err(format!("trailing content after value at offset {}", p.pos));
    }
    Ok(v)
}

// ---------------------------------------------------------------------
// ConfigFile text (.cfg, project.godot)
// ---------------------------------------------------------------------

fn config_detail(doc: &Value) -> Value {
    let sections = doc
        .get("sections")
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    json!({"sections": sections})
}

fn parse_config_text(bytes: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "config file is not UTF-8".to_string())?
        .to_string();
    let lines: Vec<&str> = text.lines().collect();
    let mut sections: Vec<Value> = Vec::new();
    let mut current: Option<usize> = None;
    let mut li = 0usize;
    while li < lines.len() {
        let lineno = li;
        let line = lines[li].trim();
        li += 1;
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let is_section = line.starts_with('[')
            && match (find_unquoted(line, ']'), find_unquoted(line, '=')) {
                (Some(close), None) => {
                    close == line.len() - 1 || line[close + 1..].trim().is_empty()
                }
                (Some(close), Some(eq)) => close < eq,
                _ => false,
            };
        if is_section {
            let close = line
                .find(']')
                .ok_or_else(|| format!("unterminated section header on line {}", lineno + 1))?;
            let name = line[1..close].to_string();
            sections.push(json!({"name": name, "entries": []}));
            current = Some(sections.len() - 1);
            continue;
        }
        let eq = find_unquoted(line, '=')
            .ok_or_else(|| format!("line {} is not a key=value entry", lineno + 1))?;
        let key = line[..eq].trim().to_string();
        // Values may span lines (arrays, dictionaries, and
        // strings with literal newlines).
        let mut value_text = line[eq + 1..].trim().to_string();
        let mut scanner = BalanceScanner::new();
        scanner.feed(&value_text);
        while (scanner.bal > 0 || scanner.in_str) && li < lines.len() {
            value_text.push('\n');
            value_text.push_str(lines[li].trim());
            scanner.feed(lines[li]);
            li += 1;
        }
        let value =
            parse_variant_text(&value_text).map_err(|e| format!("line {}: {e}", lineno + 1))?;
        let idx = match current {
            Some(i) => i,
            None => {
                sections.push(json!({"name": "", "entries": []}));
                current = Some(0);
                0
            }
        };
        if let Some(entries) = sections[idx]
            .get_mut("entries")
            .and_then(Value::as_array_mut)
        {
            entries.push(json!({"key": key, "value": value}));
        }
    }
    Ok(json!({"sections": sections}))
}

fn find_unquoted(s: &str, want: char) -> Option<usize> {
    let mut in_str = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
        } else if c == want {
            return Some(i);
        }
    }
    None
}

/// Incremental bracket-balance scanner, ignoring brackets
/// inside strings. Fed one line at a time so joining a
/// multi-line property value stays linear in the value's size
/// (a whole-value rescan per line is quadratic — it stalled the
/// vanguard gate on a 1.2 MB dialogue resource).
struct BalanceScanner {
    bal: i64,
    in_str: bool,
    escaped: bool,
}

impl BalanceScanner {
    fn new() -> Self {
        BalanceScanner {
            bal: 0,
            in_str: false,
            escaped: false,
        }
    }

    fn feed(&mut self, s: &str) {
        for c in s.chars() {
            if self.in_str {
                if self.escaped {
                    self.escaped = false;
                } else if c == '\\' {
                    self.escaped = true;
                } else if c == '"' {
                    self.in_str = false;
                }
                continue;
            }
            match c {
                '"' => self.in_str = true,
                '[' | '{' | '(' => self.bal += 1,
                ']' | '}' | ')' => self.bal -= 1,
                _ => {}
            }
        }
    }
}

// ---------------------------------------------------------------------
// Text resources (.tres)
// ---------------------------------------------------------------------

fn text_resource_detail(doc: &Value) -> Value {
    let sections = doc
        .get("sections")
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    json!({
        "resource_type": doc.get("resource_type").cloned().unwrap_or(Value::Null),
        "format": doc.get("format").cloned().unwrap_or(Value::Null),
        "sections": sections,
    })
}

fn parse_text_resource(bytes: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "text resource is not UTF-8".to_string())?
        .to_string();
    let lines: Vec<&str> = text.lines().collect();
    let mut sections: Vec<Value> = Vec::new();
    let mut resource_type: Option<Value> = None;
    let mut format: Option<Value> = None;
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i].trim();
        i += 1;
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            // Section header may itself be one bracketed form.
            let header = parse_section_header(line)?;
            let kind = header
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if kind == "gd_resource" {
                if let Some(attrs) = header.get("attributes") {
                    resource_type = attrs.get("type").cloned();
                    format = attrs.get("format").cloned();
                }
            }
            sections.push(json!({
                "kind": kind,
                "attributes": header.get("attributes").cloned().unwrap_or(json!({})),
                "properties": [],
            }));
            continue;
        }
        // Property line: key = value, possibly multi-line.
        let eq = find_unquoted(line, '=')
            .ok_or_else(|| format!("line {i} is not a property or section: {line}"))?;
        if sections.is_empty() {
            return Err(format!("property line {i} before any section header"));
        }
        let key = line[..eq].trim().to_string();
        let mut value_text = line[eq + 1..].trim().to_string();
        let mut scanner = BalanceScanner::new();
        scanner.feed(&value_text);
        while (scanner.bal > 0 || scanner.in_str) && i < lines.len() {
            value_text.push('\n');
            value_text.push_str(lines[i].trim());
            scanner.feed(lines[i]);
            i += 1;
        }
        let value =
            parse_variant_text(&value_text).map_err(|e| format!("property '{key}': {e}"))?;
        let last = sections.len() - 1;
        if let Some(props) = sections[last]
            .get_mut("properties")
            .and_then(Value::as_array_mut)
        {
            props.push(json!({"key": key, "value": value}));
        }
    }
    if sections.is_empty() {
        return Err("text resource has no sections".to_string());
    }
    Ok(json!({
        "resource_type": resource_type,
        "format": format,
        "sections": sections,
    }))
}

fn parse_section_header(line: &str) -> Result<Value, String> {
    // [kind attr=value attr=value ...]
    let inner = line
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("malformed section header: {line}"))?;
    let mut p = TextParser::new(inner);
    p.skip_ws();
    let kind = p.parse_ident();
    if kind.is_empty() {
        return Err(format!("section header without a kind: {line}"));
    }
    let mut attrs = Map::new();
    loop {
        p.skip_ws();
        if p.peek().is_none() {
            break;
        }
        // Attribute keys may contain '/', '_', '.', '-'.
        let mut key = String::new();
        while let Some(c) = p.peek() {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '.' | '-') {
                key.push(c);
                p.pos += 1;
            } else {
                break;
            }
        }
        if key.is_empty() {
            return Err(format!("bad attribute in section header: {line}"));
        }
        p.expect('=')?;
        let value = p.parse_value()?;
        attrs.insert(key, value);
    }
    Ok(json!({"kind": kind, "attributes": Value::Object(attrs)}))
}

// ---------------------------------------------------------------------
// Binary resources (.res / .scn): RSRC plain, RSCC compressed
// ---------------------------------------------------------------------

struct BinDoc {
    doc: Value,
}

fn binary_detail(doc: &Value) -> Value {
    json!({
        "resource_type": doc.get("resource_type").cloned().unwrap_or(Value::Null),
        "format_version": doc.get("format_version").cloned().unwrap_or(Value::Null),
        "compressed": doc.get("compressed").cloned().unwrap_or(Value::Null),
        "internal_resources": doc
            .get("internal_resources")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0),
        "external_resources": doc
            .get("external_resources")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0),
    })
}

struct BinReader {
    data: Vec<u8>,
    pos: usize,
    big_endian: bool,
    real_is_double: bool,
    string_map: Vec<String>,
    ext_count: usize,
    int_paths: Vec<String>,
    ver_format: u32,
    using_named_scene_ids: bool,
}

impl BinReader {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        if self.pos + n > self.data.len() {
            return Err(format!(
                "binary resource truncated at offset {} (need {n} bytes, {} remain)",
                self.pos,
                self.data.len() - self.pos
            ));
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        let a: [u8; 4] = [b[0], b[1], b[2], b[3]];
        Ok(if self.big_endian {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    }

    fn i32(&mut self) -> Result<i32, String> {
        Ok(self.u32()? as i32)
    }

    fn u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(if self.big_endian {
            u64::from_be_bytes(a)
        } else {
            u64::from_le_bytes(a)
        })
    }

    fn i64(&mut self) -> Result<i64, String> {
        Ok(self.u64()? as i64)
    }

    fn u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        let pair: [u8; 2] = [b[0], b[1]];
        let big = self.big_endian;
        Ok(if big {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        })
    }

    fn f32(&mut self) -> Result<f32, String> {
        let b = self.take(4)?;
        let a: [u8; 4] = [b[0], b[1], b[2], b[3]];
        Ok(if self.big_endian {
            f32::from_be_bytes(a)
        } else {
            f32::from_le_bytes(a)
        })
    }

    fn f64(&mut self) -> Result<f64, String> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(if self.big_endian {
            f64::from_be_bytes(a)
        } else {
            f64::from_le_bytes(a)
        })
    }

    /// `get_real`: float or double per the header flag.
    fn real(&mut self) -> Result<f64, String> {
        if self.real_is_double {
            self.f64()
        } else {
            Ok(self.f32()? as f64)
        }
    }

    fn unicode_string(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        if len > VALUE_ELEMENTS_MAX {
            return Err("binary resource string exceeds the length bound".to_string());
        }
        let raw = self.take(len)?.to_vec();
        let s = String::from_utf8(raw)
            .map_err(|_| "binary resource string is not UTF-8".to_string())?;
        // Some writers include the NUL terminator in the length.
        Ok(s.trim_end_matches('\0').to_string())
    }

    /// `_get_string`: string-table reference or inline string.
    fn table_string(&mut self) -> Result<String, String> {
        let id = self.u32()?;
        if id & 0x8000_0000 != 0 {
            let len = (id & 0x7FFF_FFFF) as usize;
            if len > VALUE_ELEMENTS_MAX {
                return Err("binary resource inline string exceeds the length bound".to_string());
            }
            let raw = self.take(len)?.to_vec();
            String::from_utf8(raw)
                .map_err(|_| "binary resource inline string is not UTF-8".to_string())
        } else {
            self.string_map
                .get(id as usize)
                .cloned()
                .ok_or_else(|| format!("string-table index {id} out of range"))
        }
    }

    fn advance_padding(&mut self, len: usize) -> Result<(), String> {
        let pad = (4 - (len % 4)) % 4;
        self.take(pad)?;
        Ok(())
    }

    fn reals(&mut self, n: usize) -> Result<Vec<f64>, String> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.real()?);
        }
        Ok(out)
    }

    fn parse_variant(&mut self, depth: usize) -> Result<Value, String> {
        if depth > VALUE_DEPTH_MAX {
            return Err("binary variant nesting exceeds the depth bound".to_string());
        }
        let prop_type = self.u32()?;
        let v = match prop_type {
            1 => Value::Null, // VARIANT_NIL
            2 => Value::Bool(self.u32()? != 0),
            3 => json!(self.i32()?),
            40 => json!(self.i64()?),
            4 => json!(self.f32()? as f64),
            41 => json!(self.f64()?),
            5 => Value::String(self.unicode_string()?),
            44 => json!({"$t": "StringName", "$v": self.unicode_string()?}),
            10 => json!({"$t": "Vector2", "$v": self.reals(2)?}),
            45 => json!({"$t": "Vector2i", "$v": [self.i32()?, self.i32()?]}),
            11 => json!({"$t": "Rect2", "$v": self.reals(4)?}),
            46 => {
                json!({"$t": "Rect2i", "$v": [self.i32()?, self.i32()?, self.i32()?, self.i32()?]})
            }
            12 => json!({"$t": "Vector3", "$v": self.reals(3)?}),
            47 => json!({"$t": "Vector3i", "$v": [self.i32()?, self.i32()?, self.i32()?]}),
            50 => json!({"$t": "Vector4", "$v": self.reals(4)?}),
            51 => {
                json!({"$t": "Vector4i", "$v": [self.i32()?, self.i32()?, self.i32()?, self.i32()?]})
            }
            13 => json!({"$t": "Plane", "$v": self.reals(4)?}),
            14 => json!({"$t": "Quaternion", "$v": self.reals(4)?}),
            15 => json!({"$t": "AABB", "$v": self.reals(6)?}),
            18 => json!({"$t": "Transform2D", "$v": self.reals(6)?}),
            16 => json!({"$t": "Basis", "$v": self.reals(9)?}),
            17 => json!({"$t": "Transform3D", "$v": self.reals(12)?}),
            52 => json!({"$t": "Projection", "$v": self.reals(16)?}),
            20 => {
                // Color is always single-precision.
                let mut rgba = Vec::with_capacity(4);
                for _ in 0..4 {
                    rgba.push(self.f32()? as f64);
                }
                json!({"$t": "Color", "$v": rgba})
            }
            22 => {
                // NodePath (format >= 3 layout).
                let name_count = self.u16()? as usize;
                let mut subname_count = self.u16()? as u32;
                let absolute = subname_count & 0x8000 != 0;
                subname_count &= 0x7FFF;
                if self.ver_format < 3 {
                    subname_count += 1;
                }
                if name_count + subname_count as usize > VALUE_ELEMENTS_MAX {
                    return Err("NodePath exceeds the element bound".to_string());
                }
                let mut names = Vec::new();
                for _ in 0..name_count {
                    names.push(self.table_string()?);
                }
                let mut subnames = Vec::new();
                for _ in 0..subname_count {
                    subnames.push(self.table_string()?);
                }
                json!({"$t": "NodePath", "$v": {"names": names, "subnames": subnames, "absolute": absolute}})
            }
            23 => json!({"$t": "RID", "$v": self.u32()?}),
            24 => {
                // Object: structural reference only, never an instance.
                let objtype = self.u32()?;
                match objtype {
                    0 => json!({"$t": "Object", "$v": Value::Null}),
                    1 => {
                        let t = self.unicode_string()?;
                        let p = self.unicode_string()?;
                        json!({"$t": "Object", "$v": {"external": {"type": t, "path": p}}})
                    }
                    2 => {
                        let index = self.u32()?;
                        let path = if self.using_named_scene_ids {
                            self.int_paths.get(index as usize).cloned().ok_or_else(|| {
                                format!("internal resource index {index} out of range")
                            })?
                        } else {
                            format!("local://{index}")
                        };
                        json!({"$t": "Object", "$v": {"internal_index": index, "path": path}})
                    }
                    3 => {
                        let index = self.u32()?;
                        if (index as usize) >= self.ext_count {
                            return Err(format!("external resource index {index} out of range"));
                        }
                        json!({"$t": "Object", "$v": {"external_index": index}})
                    }
                    other => return Err(format!("unknown object sub-kind {other}")),
                }
            }
            25 => json!({"$t": "InputEvent", "$v": Value::Null}),
            42 => json!({"$t": "Callable", "$v": Value::Null}),
            43 => json!({"$t": "Signal", "$v": Value::Null}),
            26 => {
                let len = (self.u32()? & 0x7FFF_FFFF) as usize;
                if len > VALUE_ELEMENTS_MAX {
                    return Err("dictionary exceeds the element bound".to_string());
                }
                let mut entries = Vec::with_capacity(len);
                let mut all_string_keys = true;
                for _ in 0..len {
                    let k = self.parse_variant(depth + 1)?;
                    let val = self.parse_variant(depth + 1)?;
                    let k = match stringname_key(&k) {
                        Some(s) => Value::String(s),
                        None => k,
                    };
                    if !k.is_string() {
                        all_string_keys = false;
                    }
                    entries.push((k, val));
                }
                if all_string_keys {
                    let mut map = Map::new();
                    for (k, v) in entries {
                        map.insert(k.as_str().unwrap_or_default().to_string(), v);
                    }
                    Value::Object(map)
                } else {
                    let pairs: Vec<Value> =
                        entries.into_iter().map(|(k, v)| json!([k, v])).collect();
                    json!({"$t": "Dictionary", "$v": pairs})
                }
            }
            30 => {
                let len = (self.u32()? & 0x7FFF_FFFF) as usize;
                if len > VALUE_ELEMENTS_MAX {
                    return Err("array exceeds the element bound".to_string());
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.parse_variant(depth + 1)?);
                }
                Value::Array(items)
            }
            31 => {
                // Byte arrays are hashed, never materialised as
                // values, so their bound is the byte bound, not
                // the element bound (font data runs to megabytes).
                let len = self.u32()? as usize;
                if len > READ_BYTES_MAX as usize {
                    return Err("packed byte array exceeds the byte bound".to_string());
                }
                let raw = self.take(len)?.to_vec();
                self.advance_padding(len)?;
                json!({"$t": "PackedByteArray", "$v": {"len": len, "sha256": sha256_hex(&raw)}})
            }
            32 => self.packed_i32()?,
            48 => self.packed_i64()?,
            33 => self.packed_f32()?,
            49 => self.packed_f64()?,
            34 => {
                let len = self.u32()? as usize;
                if len > VALUE_ELEMENTS_MAX {
                    return Err("packed string array exceeds the element bound".to_string());
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(Value::String(self.unicode_string()?));
                }
                json!({"$t": "PackedStringArray", "$v": items})
            }
            37 => self.packed_reals("PackedVector2Array", 2)?,
            35 => self.packed_reals("PackedVector3Array", 3)?,
            53 => self.packed_reals("PackedVector4Array", 4)?,
            36 => {
                let len = self.u32()? as usize;
                if len > VALUE_ELEMENTS_MAX {
                    return Err("packed color array exceeds the element bound".to_string());
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    let mut rgba = Vec::with_capacity(4);
                    for _ in 0..4 {
                        rgba.push(self.f32()? as f64);
                    }
                    items.push(json!(rgba));
                }
                json!({"$t": "PackedColorArray", "$v": items})
            }
            other => return Err(format!("unknown binary variant type id {other}")),
        };
        Ok(v)
    }

    fn packed_i32(&mut self) -> Result<Value, String> {
        let len = self.u32()? as usize;
        if len > VALUE_ELEMENTS_MAX {
            return Err("packed array exceeds the element bound".to_string());
        }
        let mut items = Vec::with_capacity(len);
        for _ in 0..len {
            items.push(json!(self.i32()?));
        }
        Ok(json!({"$t": "PackedInt32Array", "$v": items}))
    }

    fn packed_i64(&mut self) -> Result<Value, String> {
        let len = self.u32()? as usize;
        if len > VALUE_ELEMENTS_MAX {
            return Err("packed array exceeds the element bound".to_string());
        }
        let mut items = Vec::with_capacity(len);
        for _ in 0..len {
            items.push(json!(self.i64()?));
        }
        Ok(json!({"$t": "PackedInt64Array", "$v": items}))
    }

    fn packed_f32(&mut self) -> Result<Value, String> {
        let len = self.u32()? as usize;
        if len > VALUE_ELEMENTS_MAX {
            return Err("packed array exceeds the element bound".to_string());
        }
        let mut items = Vec::with_capacity(len);
        for _ in 0..len {
            items.push(json!(self.f32()? as f64));
        }
        Ok(json!({"$t": "PackedFloat32Array", "$v": items}))
    }

    fn packed_f64(&mut self) -> Result<Value, String> {
        let len = self.u32()? as usize;
        if len > VALUE_ELEMENTS_MAX {
            return Err("packed array exceeds the element bound".to_string());
        }
        let mut items = Vec::with_capacity(len);
        for _ in 0..len {
            items.push(json!(self.f64()?));
        }
        Ok(json!({"$t": "PackedFloat64Array", "$v": items}))
    }

    fn packed_reals(&mut self, name: &str, width: usize) -> Result<Value, String> {
        let len = self.u32()? as usize;
        if len > VALUE_ELEMENTS_MAX {
            return Err("packed array exceeds the element bound".to_string());
        }
        let mut items = Vec::with_capacity(len);
        for _ in 0..len {
            items.push(json!(self.reals(width)?));
        }
        Ok(json!({"$t": name, "$v": items}))
    }
}

/// Decompress an RSCC stream (FileAccessCompressed layout:
/// magic, u32 mode, u32 block size, u32 total, per-block u32
/// compressed sizes, then the blocks).
fn decompress_rscc(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() < 16 {
        return Err("RSCC stream truncated before its header".to_string());
    }
    let le32 = |at: usize| -> u32 {
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    };
    let mode = le32(4);
    let block_size = le32(8) as usize;
    let total = le32(12) as usize;
    if block_size == 0 {
        return Err("RSCC stream has a zero block size".to_string());
    }
    if total > READ_BYTES_MAX as usize {
        return Err("RSCC decompressed size exceeds the read bound".to_string());
    }
    let block_count = total / block_size + 1;
    let table_end = 16 + 4 * block_count;
    if bytes.len() < table_end {
        return Err("RSCC stream truncated in its block table".to_string());
    }
    let mut sizes = Vec::with_capacity(block_count);
    for i in 0..block_count {
        sizes.push(le32(16 + 4 * i) as usize);
    }
    let mut out: Vec<u8> = Vec::with_capacity(total);
    let mut at = table_end;
    for (i, csize) in sizes.iter().enumerate() {
        if at + csize > bytes.len() {
            return Err("RSCC stream truncated in a compressed block".to_string());
        }
        let block = &bytes[at..at + csize];
        at += csize;
        let plain_len = if i + 1 == block_count {
            total % block_size
        } else {
            block_size
        };
        let plain = match mode {
            0 => {
                // FASTLZ: Godot's vendored fastlz level 1.
                fastlz_decompress(block, plain_len)?
            }
            1 | 3 => {
                use std::io::Read;
                let mut dec: Box<dyn Read> = if mode == 1 {
                    Box::new(flate2::read::DeflateDecoder::new(block))
                } else {
                    Box::new(flate2::read::GzDecoder::new(block))
                };
                let mut buf = Vec::with_capacity(plain_len);
                dec.read_to_end(&mut buf)
                    .map_err(|e| format!("deflate/gzip decompression failed: {e}"))?;
                buf
            }
            2 => zstd::bulk::decompress(block, plain_len)
                .map_err(|e| format!("zstd decompression failed: {e}"))?,
            4 => {
                return Err(
                    "RSCC compression mode 4 (BROTLI) is named but not read by this rung"
                        .to_string(),
                );
            }
            other => return Err(format!("unknown RSCC compression mode {other}")),
        };
        if plain.len() != plain_len {
            return Err(format!(
                "RSCC block {i} decompressed to {} bytes, expected {plain_len}",
                plain.len()
            ));
        }
        out.extend_from_slice(&plain);
    }
    if out.len() != total {
        return Err("RSCC decompressed length does not match its header".to_string());
    }
    Ok(out)
}

/// FastLZ level-1 decompression (the format Godot's
/// `Compression::MODE_FASTLZ` writes), bounded to the declared
/// output length.
fn fastlz_decompress(input: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    let mut i = 0usize;
    while i < input.len() {
        let control = input[i] as usize;
        i += 1;
        if control < 32 {
            let len = control + 1;
            if i + len > input.len() || out.len() + len > expected {
                return Err("fastlz literal run overruns its bounds".to_string());
            }
            out.extend_from_slice(&input[i..i + len]);
            i += len;
        } else {
            let mut len = control >> 5;
            let ref_offset_high = (control & 0x1F) as usize;
            if len == 7 {
                if i >= input.len() {
                    return Err("fastlz stream truncated in a match length".to_string());
                }
                len += input[i] as usize;
                i += 1;
            }
            if i >= input.len() {
                return Err("fastlz stream truncated in a match offset".to_string());
            }
            let dist = (ref_offset_high << 8) + input[i] as usize + 1;
            i += 1;
            len += 2;
            if dist > out.len() || out.len() + len > expected {
                return Err("fastlz match overruns its bounds".to_string());
            }
            let start = out.len() - dist;
            for k in 0..len {
                let b = out[start + k];
                out.push(b);
            }
        }
    }
    if out.len() != expected {
        return Err("fastlz decompressed length mismatch".to_string());
    }
    Ok(out)
}

fn parse_binary_resource(bytes: &[u8]) -> Result<BinDoc, String> {
    let compressed = bytes.starts_with(b"RSCC");
    // RSCC wraps the whole resource stream: the compressed
    // payload begins directly with the big-endian field (the
    // RSRC magic is replaced by RSCC, per
    // resource_format_binary.cpp's open()).
    let data: Vec<u8> = if compressed {
        decompress_rscc(bytes)?
    } else {
        if !bytes.starts_with(b"RSRC") {
            return Err("binary resource does not start with RSRC/RSCC magic".to_string());
        }
        bytes.to_vec()
    };
    let mut r = BinReader {
        data,
        pos: if compressed { 0 } else { 4 },
        big_endian: false,
        real_is_double: false,
        string_map: Vec::new(),
        ext_count: 0,
        int_paths: Vec::new(),
        ver_format: 0,
        using_named_scene_ids: false,
    };
    let big_endian = r.u32()? != 0;
    r.big_endian = big_endian;
    let use_real64 = r.u32()? != 0;
    let ver_major = r.u32()?;
    let ver_minor = r.u32()?;
    let ver_format = r.u32()?;
    r.ver_format = ver_format;
    if ver_format > 6 || ver_major > 4 {
        return Err(format!(
            "binary resource format {ver_format} / engine {ver_major}.{ver_minor} is newer \
             than this reader implements"
        ));
    }
    let resource_type = r.unicode_string()?;
    let _importmd_ofs = r.u64()?;
    let flags = r.u32()?;
    r.using_named_scene_ids = flags & 1 != 0;
    let using_uids = flags & 2 != 0;
    r.real_is_double = use_real64 || (flags & 4 != 0);
    let _uid = r.u64()?;
    let _ = using_uids;
    let script_class = if flags & 8 != 0 {
        Some(r.unicode_string()?)
    } else {
        None
    };
    // RESERVED_FIELDS = 11 u32 skips.
    for _ in 0..11 {
        r.u32()?;
    }
    let string_count = r.u32()? as usize;
    if string_count > VALUE_ELEMENTS_MAX {
        return Err("string table exceeds the element bound".to_string());
    }
    for _ in 0..string_count {
        let s = r.unicode_string()?;
        r.string_map.push(s);
    }
    let ext_count = r.u32()? as usize;
    if ext_count > VALUE_ELEMENTS_MAX {
        return Err("external resource table exceeds the element bound".to_string());
    }
    r.ext_count = ext_count;
    let mut ext_resources = Vec::with_capacity(ext_count);
    for _ in 0..ext_count {
        let t = r.unicode_string()?;
        let p = r.unicode_string()?;
        let uid = if using_uids { Some(r.u64()?) } else { None };
        ext_resources.push(json!({"type": t, "path": p, "uid": uid}));
    }
    let int_count = r.u32()? as usize;
    if int_count > VALUE_ELEMENTS_MAX {
        return Err("internal resource table exceeds the element bound".to_string());
    }
    let mut int_table: Vec<(String, u64)> = Vec::with_capacity(int_count);
    for _ in 0..int_count {
        let p = r.unicode_string()?;
        let off = r.u64()?;
        r.int_paths.push(p.clone());
        int_table.push((p, off));
    }

    let mut internal_resources = Vec::with_capacity(int_count);
    for (path, offset) in &int_table {
        let off = *offset as usize;
        if off >= r.data.len() {
            return Err(format!(
                "internal resource '{path}' offset {off} is out of bounds"
            ));
        }
        r.pos = off;
        let class = r.unicode_string()?;
        let prop_count = r.u32()? as usize;
        if prop_count > VALUE_ELEMENTS_MAX {
            return Err("property count exceeds the element bound".to_string());
        }
        let mut props = Vec::with_capacity(prop_count);
        for _ in 0..prop_count {
            let name = r.table_string()?;
            let value = r.parse_variant(0)?;
            props.push(json!({"key": name, "value": value}));
        }
        internal_resources.push(json!({
            "path": path,
            "offset": offset,
            "class": class,
            "properties": props,
        }));
    }

    Ok(BinDoc {
        doc: json!({
            "resource_type": resource_type,
            "script_class": script_class,
            "engine_version": [ver_major, ver_minor],
            "format_version": ver_format,
            "big_endian": big_endian,
            "real_is_double": r.real_is_double,
            "compressed": compressed,
            "external_resources": ext_resources,
            "internal_resources": internal_resources,
        }),
    })
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tree(test_name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "fathom-godot-save-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn write_file(root: &Path, relative: &str, contents: &[u8]) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn run(root: &Path) -> Value {
        let cfg = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let registry = Registry::new();
        decode_godot_save(
            &registry,
            &cfg,
            &json!({"target": root.display().to_string()}),
        )
        .expect("decode_godot_save should succeed")
    }

    fn file_row<'a>(evidence: &'a Value, suffix: &str) -> &'a Value {
        evidence["findings"][0]["facts"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"].as_str().unwrap_or("").ends_with(suffix))
            .expect("row present")
    }

    #[test]
    fn reads_json_lines_save_and_hex_export() {
        let root = build_tree("json-lines");
        write_file(
            &root,
            "globals.save",
            b"{\"version\": 1000901, \"Settings\": {\"Rez\": 1}}\n",
        );
        write_file(
            &root,
            "slot1.save",
            b"{\"version\": 1000901, \"Player\": {\"Points\": 7}, \"Mia\": {\"CurrentTF\": \"Default\"}}\n",
        );
        // Hex export of {"GLOBAL":{"version":1},"SAVES":{}}
        let export = "{\"GLOBAL\":{\"version\":1},\"SAVES\":{}}";
        let hex: String = export.bytes().map(|b| format!("{b:02x}")).collect();
        write_file(&root, "export.save", hex.as_bytes());
        let evidence = run(&root);
        let g = file_row(&evidence, "globals.save");
        assert_eq!(g["status"], "parsed");
        assert_eq!(g["family"], "json_lines_save");
        assert_eq!(g["document"]["Settings"]["Rez"], 1);
        let s = file_row(&evidence, "slot1.save");
        assert_eq!(s["document"]["Player"]["Points"], 7);
        let e = file_row(&evidence, "export.save");
        assert_eq!(e["status"], "parsed");
        assert_eq!(e["detail"]["form"], "hex_encoded_json_export");
        assert_eq!(e["document"]["GLOBAL"]["version"], 1);
    }

    #[test]
    fn reads_config_and_text_resource() {
        let root = build_tree("config-tres");
        write_file(
            &root,
            "project.godot",
            b"; comment\nconfig_version=5\n\n[application]\nconfig/name=\"Fixture\"\nrun/main_scene=\"res://main.tscn\"\n\n[display]\nwindow/size/viewport_width=1152\n",
        );
        write_file(
            &root,
            "data.tres",
            b"[gd_resource type=\"Resource\" script_class=\"FixtureData\" format=3]\n\n[resource]\nname = \"Widget\"\ncount = 3\nweights = PackedFloat32Array(0.5, 1.5)\nlookup = {\"a\": 1, 2: \"b\"}\npos = Vector2(5, 6)\n",
        );
        let evidence = run(&root);
        let c = file_row(&evidence, "project.godot");
        assert_eq!(c["status"], "parsed");
        assert_eq!(c["family"], "config_file");
        let sections = c["document"]["sections"].as_array().unwrap();
        let app = sections
            .iter()
            .find(|s| s["name"] == "application")
            .unwrap();
        assert_eq!(app["entries"][0]["value"], "Fixture");
        let t = file_row(&evidence, "data.tres");
        assert_eq!(t["status"], "parsed");
        assert_eq!(t["detail"]["resource_type"], "Resource");
        let props = t["document"]["sections"][1]["properties"]
            .as_array()
            .unwrap();
        let lookup = props.iter().find(|p| p["key"] == "lookup").unwrap();
        assert_eq!(lookup["value"]["$t"], "Dictionary");
        let pos = props.iter().find(|p| p["key"] == "pos").unwrap();
        assert_eq!(pos["value"]["$t"], "Vector2");
    }

    #[test]
    fn corrupt_save_is_a_named_failure_not_a_skip() {
        let root = build_tree("corrupt");
        write_file(&root, "broken.save", b"{not json}\n");
        write_file(&root, "blob.dat", &[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3]);
        let evidence = run(&root);
        let facts = &evidence["findings"][0]["facts"];
        assert_eq!(facts["failed"], 2);
        let b = file_row(&evidence, "broken.save");
        assert_eq!(b["status"], "failed");
        assert!(b["error"].as_str().unwrap().contains("JSON parse failed"));
        let d = file_row(&evidence, "blob.dat");
        assert_eq!(d["status"], "failed");
        assert!(d["error"].as_str().unwrap().contains("refused by name"));
    }

    #[test]
    fn reads_plain_rsrc_binary_resource() {
        // Hand-built RSRC: one internal resource of class
        // "FixtureRes" with one int property "count" = 42 and
        // one string property "label" = "hi".
        fn w32(data: &mut Vec<u8>, v: u32) {
            data.extend_from_slice(&v.to_le_bytes());
        }
        fn w64(data: &mut Vec<u8>, v: u64) {
            data.extend_from_slice(&v.to_le_bytes());
        }
        fn wstr(data: &mut Vec<u8>, s: &str) {
            data.extend_from_slice(&(s.len() as u32).to_le_bytes());
            data.extend_from_slice(s.as_bytes());
        }
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(b"RSRC");
        w32(&mut data, 0); // big_endian
        w32(&mut data, 0); // use_real64
        w32(&mut data, 4); // ver major
        w32(&mut data, 7); // ver minor
        w32(&mut data, 6); // ver format
        wstr(&mut data, "FixtureRes");
        w64(&mut data, 0); // importmd ofs
        w32(&mut data, 0); // flags
        w64(&mut data, 0); // uid skip
        for _ in 0..11 {
            w32(&mut data, 0); // reserved
        }
        w32(&mut data, 2); // string table: "count", "label"
        wstr(&mut data, "count");
        wstr(&mut data, "label");
        w32(&mut data, 0); // ext resources
        w32(&mut data, 1); // int resources
        wstr(&mut data, "local://0");
        let offset_pos = data.len();
        w64(&mut data, 0); // patched below
        let offset = data.len() as u64;
        data[offset_pos..offset_pos + 8].copy_from_slice(&offset.to_le_bytes());
        wstr(&mut data, "FixtureRes");
        w32(&mut data, 2); // property count
        w32(&mut data, 0); // name = string table 0 ("count")
        w32(&mut data, 3); // VARIANT_INT
        w32(&mut data, 42);
        w32(&mut data, 1); // name = string table 1 ("label")
        w32(&mut data, 5); // VARIANT_STRING
        wstr(&mut data, "hi");
        let root = build_tree("rsrc");
        write_file(&root, "fixture.res", &data);
        let evidence = run(&root);
        let row = file_row(&evidence, "fixture.res");
        assert_eq!(row["status"], "parsed", "error: {}", row["error"]);
        assert_eq!(row["family"], "binary_resource");
        let internal = &row["document"]["internal_resources"][0];
        assert_eq!(internal["class"], "FixtureRes");
        assert_eq!(internal["properties"][0]["value"], 42);
        assert_eq!(internal["properties"][1]["value"], "hi");
    }
}
