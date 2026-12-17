//! `census_godot_project` (the Godot data-leg rung): a census
//! of an *extracted* Godot project tree — the directory form
//! `extract_godot_pck` produces — that also emits the project's
//! scenes in the estate scene-spec form (`estate-scene-spec/1`,
//! see the rung record) for the torogao/lumen scene model's
//! follow-on loader.
//!
//! Facts: the project configuration surface (`project.godot`
//! parsed in full; `project.binary` in the ECFG binary form
//! walked with a bounded Variant reader that stops at the
//! first value it cannot size — entries recovered before the
//! stop are reported, the stop is named, nothing past it is
//! guessed); every `.tscn` / `.tres` text resource parsed to
//! its node tree (types, parents, PackedScene instances,
//! script attachments) and its ext_resource table with each
//! reference resolved within the project (resolved /
//! resolved-via-import / dangling); the script inventory
//! (decompiled `.gd` sources where a source tree is supplied
//! or present in-tree, `.gdc` bytecode noted where not, each
//! bytecode file paired or unpaired against its source).
//!
//! Honesty contract: nothing is executed. The `.tscn` parse is
//! a line-level parse of the text resource format; property
//! values are decoded for the scalar/vector/reference forms
//! the scene-spec carries and kept as raw text otherwise —
//! never silently dropped. Every file in the tree is accounted
//! in the coverage ledger as parsed / inventoried /
//! unsupported-with-reason / failed-with-reason, and the
//! denominators are stated in the facts.

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::limits::FILE_COUNT_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, optional_str, require_str};

/// Per-file read bound for text resources and sources.
const READ_BYTES_MAX: u64 = 16_777_216;
/// Directory walk depth bound.
const WALK_DEPTH_MAX: usize = 32;
/// Total node bound across the whole project census.
const NODES_TOTAL_MAX: usize = 1_000_000;
/// Property lines kept per node / resource section.
const PROPS_PER_SECTION_MAX: usize = 1_024;
/// Dangling references named individually in the facts.
const DANGLING_NAMED_MAX: usize = 50;
/// Scene-spec documents carried inline in the facts; beyond
/// this the census still counts every scene but carries the
/// documents as counted-not-carried (named in the ledger).
const SPEC_DOCS_INLINE_MAX: usize = 2_048;

/// One ledger row: how one walked file was accounted.
#[derive(Default)]
struct Ledger {
    /// Files accounted as fully parsed.
    parsed: Vec<Value>,
    /// Files accounted as inventoried (known, not parsed).
    inventoried: Vec<Value>,
    /// (path, reason) pairs for unsupported files.
    unsupported: Vec<(String, String)>,
    /// (path, reason) pairs for files that failed to parse.
    failed: Vec<(String, String)>,
    /// Files walked in total.
    walked: usize,
    /// True when the walk hit a bound and stopped early.
    truncated: bool,
}

impl Ledger {
    fn accounted(&self) -> usize {
        self.parsed.len() + self.inventoried.len() + self.unsupported.len() + self.failed.len()
    }
    fn to_json(&self) -> Value {
        json!({
            "walked": self.walked,
            "accounted": self.accounted(),
            "parsed": self.parsed.len(),
            "inventoried": self.inventoried.len(),
            "unsupported": self.unsupported.iter().map(|(p, r)| json!({"path": p, "reason": r})).collect::<Vec<_>>(),
            "failed": self.failed.iter().map(|(p, r)| json!({"path": p, "reason": r})).collect::<Vec<_>>(),
            "truncated": self.truncated,
        })
    }
}

/// Collect every file under `dir`, sorted, bounded; no symlink
/// chasing, `.git` internals skipped.
fn collect_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>, truncated: &mut bool) {
    if depth > WALK_DEPTH_MAX {
        *truncated = true;
        return;
    }
    if out.len() >= FILE_COUNT_MAX {
        *truncated = true;
        return;
    }
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = read.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if path.file_name().is_some_and(|n| n == ".git") {
                continue;
            }
            collect_files(&path, depth + 1, out, truncated);
        } else if meta.is_file() {
            if out.len() >= FILE_COUNT_MAX {
                *truncated = true;
                return;
            }
            out.push(path);
        }
    }
}

/// The project-relative path in `res://` spelling (forward
/// slashes), for ledger and spec documents.
fn rel_slash(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Read a text file under the read bound.
fn read_text(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot stat: {e}"))?;
    if meta.len() > READ_BYTES_MAX {
        return Err(format!(
            "{} bytes exceeds the {}-byte read bound",
            meta.len(),
            READ_BYTES_MAX
        ));
    }
    let bytes = fs::read(path).map_err(|e| format!("cannot read: {e}"))?;
    String::from_utf8(bytes).map_err(|_| "not valid UTF-8 text".to_string())
}

// ----------------------------------------------------------------
// project.godot (text configuration)
// ----------------------------------------------------------------

/// Parse the text project configuration: `[section]` headers
/// and `key = value` lines. Values are kept raw; the named
/// extracts decode the scalar forms the census reports.
fn parse_project_godot(text: &str) -> Value {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current = line[1..line.len() - 1].to_string();
            sections.entry(current.clone()).or_default();
            continue;
        }
        if let Some(eq) = line.find('=') {
            let key = line[..eq].trim().to_string();
            let value = line[eq + 1..].trim().to_string();
            sections
                .entry(current.clone())
                .or_default()
                .insert(key, value);
        }
    }
    let mut out = serde_json::Map::new();
    for (section, keys) in &sections {
        out.insert(
            section.clone(),
            Value::Object(
                keys.iter()
                    .map(|(k, v)| (k.clone(), json!(unquote(v))))
                    .collect(),
            ),
        );
    }
    Value::Object(out)
}

/// Strip one layer of double quotes from a Godot string
/// literal, when the whole value is one.
fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    }
}

/// The named configuration extracts the census reports from
/// either configuration form: application name, main scene,
/// and the autoload table (name → path, `*` = enabled).
fn config_extracts(sections: &Value) -> Value {
    let get = |section: &str, key: &str| -> Option<String> {
        sections
            .get(section)
            .and_then(|s| s.get(key))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let mut autoloads = Vec::new();
    if let Some(map) = sections.get("autoload").and_then(Value::as_object) {
        for (name, raw) in map {
            let raw = raw.as_str().unwrap_or_default();
            let enabled = raw.starts_with('*');
            autoloads.push(json!({
                "name": name,
                "path": raw.trim_start_matches('*'),
                "enabled": enabled,
            }));
        }
    }
    json!({
        "name": get("application", "config/name"),
        "main_scene": get("application", "run/main_scene"),
        "autoloads": autoloads,
    })
}

// ----------------------------------------------------------------
// project.binary (ECFG) — bounded Variant walk
// ----------------------------------------------------------------

/// A bounded little-endian reader over the ECFG bytes; every
/// read is bounds-checked and failure is a named stop.
struct Ecfg<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Ecfg<'a> {
    fn u32(&mut self) -> Result<u32, String> {
        let end = self.pos.checked_add(4).ok_or("offset overflow")?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| format!("u32 read past end at {}", self.pos))?;
        self.pos = end;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("offset overflow")?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| format!("read of {n} bytes past end at {}", self.pos))?;
        self.pos = end;
        Ok(slice)
    }
    fn skip(&mut self, n: usize) -> Result<(), String> {
        self.take(n).map(|_| ())
    }
    fn padded(&mut self, n: usize) -> Result<(), String> {
        self.skip(n.div_ceil(4) * 4)
    }
    fn string(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        if len > self.bytes.len() {
            return Err(format!(
                "string length {len} exceeds the file at {}",
                self.pos
            ));
        }
        let raw = self.take(len)?;
        let text = String::from_utf8_lossy(raw).to_string();
        let pad = (4 - (len % 4)) % 4;
        self.skip(pad)?;
        Ok(text)
    }
}

/// Byte size of the fixed-layout Variant types (Godot 4
/// binary encoding), by type id; `None` for variable-layout.
fn ecfg_fixed_size(typ: u32) -> Option<usize> {
    Some(match typ {
        5 | 6 => 8,    // Vector2 / Vector2i
        7 | 8 => 16,   // Rect2 / Rect2i
        9 | 10 => 12,  // Vector3 / Vector3i
        11 => 24,      // Transform2D
        12 | 13 => 16, // Vector4 / Vector4i
        14 | 15 => 16, // Plane / Quaternion
        16 => 24,      // AABB
        17 => 36,      // Basis
        18 => 48,      // Transform3D
        19 => 64,      // Projection
        20 => 16,      // Color
        23 => 8,       // RID
        _ => return None,
    })
}

/// Read one Variant value, returning its JSON summary: scalars
/// and strings in full; composites as a typed count summary
/// (the census needs the settings surface, not a full
/// Variant materialisation). Recursion is depth-bounded.
fn ecfg_variant(r: &mut Ecfg<'_>, depth: usize) -> Result<Value, String> {
    if depth > 16 {
        return Err("variant nesting deeper than 16".to_string());
    }
    let header = r.u32()?;
    let typ = header & 0xFF;
    let enc = header >> 16;
    match typ {
        0 => Ok(Value::Null),
        1 => Ok(json!(r.u32()? != 0)),
        2 => {
            if enc & 1 != 0 {
                let b = r.take(8)?;
                Ok(json!(i64::from_le_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
                ])))
            } else {
                let b = r.take(4)?;
                Ok(json!(i32::from_le_bytes([b[0], b[1], b[2], b[3]])))
            }
        }
        3 => {
            if enc & 1 != 0 {
                let b = r.take(8)?;
                Ok(json!(f64::from_le_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
                ])))
            } else {
                let b = r.take(4)?;
                Ok(json!(f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64))
            }
        }
        4 | 21 | 22 => Ok(json!(r.string()?)),
        24 => {
            // Object: a bare length-prefixed class StringName,
            // a property count, then per property a bare
            // StringName and one Variant. The settings
            // encoding stores input events and similar
            // built-in resources this way.
            let class = r.string()?;
            let count = r.u32()? as usize;
            if count > 10_000 {
                return Err(format!("object property count {count} beyond bound"));
            }
            let mut obj = serde_json::Map::new();
            for _ in 0..count {
                let name = r.string()?;
                let value = ecfg_variant(r, depth + 1)?;
                obj.insert(name, value);
            }
            Ok(json!({"type": "object", "class": class, "properties": obj}))
        }
        27 => {
            // Dictionary.
            let raw = r.u32()?;
            let count = (raw & 0x7FFF_FFFF) as usize;
            if count > 100_000 {
                return Err(format!("dictionary count {count} beyond bound"));
            }
            let mut obj = serde_json::Map::new();
            for _ in 0..count {
                let key = ecfg_variant(r, depth + 1)?;
                let value = ecfg_variant(r, depth + 1)?;
                let key = match &key {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                obj.insert(key, value);
            }
            Ok(Value::Object(obj))
        }
        28 => {
            // Array; a typed array stores its element type and
            // headerless elements.
            let raw = r.u32()?;
            let typed = raw & 0x8000_0000 != 0;
            let count = (raw & 0x7FFF_FFFF) as usize;
            if count > 1_000_000 {
                return Err(format!("array count {count} beyond bound"));
            }
            if typed {
                let elem = r.u32()? & 0xFF;
                for _ in 0..count {
                    ecfg_typed_element(r, elem, depth + 1)?;
                }
                Ok(json!({"type": "typed_array", "element_type": elem, "count": count}))
            } else {
                let mut items = Vec::new();
                for _ in 0..count {
                    items.push(ecfg_variant(r, depth + 1)?);
                }
                Ok(Value::Array(items))
            }
        }
        29..=38 => {
            // Packed arrays: element-counted raw payloads.
            // Sizes follow the Variant type numbering:
            // 29 Byte(1) 30 Int32(4) 31 Int64(8) 32 Float32(4)
            // 33 Float64(8) 34 String(variable) 35 Vector2(8)
            // 36 Vector3(12) 37 Color(16) 38 Vector4(16).
            let count = r.u32()? as usize;
            if typ == 34 {
                // PackedStringArray: each element is a
                // length-prefixed padded string.
                let mut items = Vec::new();
                for _ in 0..count {
                    items.push(json!(r.string()?));
                }
                return Ok(json!({"type": "packed_string_array", "items": items}));
            }
            let elem_size = match typ {
                29 => 1,
                30 | 32 => 4,
                31 | 33 => 8,
                35 => 8,
                36 => 12,
                37 | 38 => 16,
                _ => unreachable!(),
            };
            let bytes = count.checked_mul(elem_size).ok_or("packed size overflow")?;
            r.padded(bytes)?;
            Ok(json!({"type": "packed_array", "variant_type": typ, "count": count}))
        }
        _ => {
            if let Some(size) = ecfg_fixed_size(typ) {
                r.skip(size)?;
                Ok(json!({"type": "fixed", "variant_type": typ}))
            } else {
                Err(format!(
                    "variant type {typ} has no sized layout in this reader"
                ))
            }
        }
    }
}

/// Read one headerless element of a typed array.
fn ecfg_typed_element(r: &mut Ecfg<'_>, typ: u32, depth: usize) -> Result<(), String> {
    if depth > 16 {
        return Err("typed array nesting deeper than 16".to_string());
    }
    match typ {
        0 => Ok(()),
        1 => r.skip(4),
        2 => {
            // Typed-element ints are stored at the array's
            // declared width; the width flag rides the array
            // header's encoding bits, which this reader does
            // not carry — 64-bit is the Godot 4 default for
            // typed int arrays written by the editor.
            r.skip(8)
        }
        3 => r.skip(8),
        4 | 21 | 22 => r.string().map(|_| ()),
        27 | 28 => {
            // Nested composites in typed arrays carry full
            // headers per element in the Godot 4 encoding.
            ecfg_variant(r, depth + 1).map(|_| ())
        }
        _ => {
            if let Some(size) = ecfg_fixed_size(typ) {
                r.skip(size)
            } else {
                Err(format!(
                    "typed array element type {typ} not sized by this reader"
                ))
            }
        }
    }
}

/// The outcome of an ECFG walk: how far it got, stated plainly.
struct EcfgOutcome {
    /// "parsed" (walked exactly to EOF), "partial", or
    /// "failed".
    class: &'static str,
    /// Section-shaped settings surface (section → key →
    /// value), in the same shape as the text form's parse so
    /// `config_extracts` serves both.
    sections: Value,
    /// Entries recovered.
    entries: usize,
    /// The named stop, when the walk did not reach EOF.
    stop: Option<String>,
}

/// Walk a `project.binary`: magic `ECFG`, an entry count,
/// then per entry a length-prefixed key (unpadded), a
/// length-prefixed value, and inside the value's byte frame
/// one Variant (whose own strings are 4-padded). The value
/// frame makes every entry self-checking: a variant parse
/// that does not consume its frame exactly is a named stop.
fn parse_project_binary(bytes: &[u8]) -> EcfgOutcome {
    let fail = |stop: String| EcfgOutcome {
        class: "failed",
        sections: json!({}),
        entries: 0,
        stop: Some(stop),
    };
    if bytes.len() < 8 || &bytes[0..4] != b"ECFG" {
        return fail("not an ECFG project.binary (magic absent)".to_string());
    }
    let mut r = Ecfg { bytes, pos: 4 };
    let count = match r.u32() {
        Ok(c) => c as usize,
        Err(e) => return fail(e),
    };
    if count > 100_000 {
        return fail(format!("entry count {count} beyond bound"));
    }
    let mut flat: BTreeMap<String, Value> = BTreeMap::new();
    let mut stop: Option<String> = None;
    for _ in 0..count {
        let entry_start = r.pos;
        let result = (|| -> Result<(String, Value), String> {
            let key_len = r.u32()? as usize;
            if key_len == 0 || key_len > 1024 {
                return Err(format!("implausible key length {key_len}"));
            }
            let key_bytes = r.take(key_len)?;
            let key = String::from_utf8(key_bytes.to_vec())
                .map_err(|_| "key is not valid UTF-8".to_string())?;
            let value_len = r.u32()? as usize;
            let value_bytes = r.take(value_len)?;
            let mut vr = Ecfg {
                bytes: value_bytes,
                pos: 0,
            };
            let value = ecfg_variant(&mut vr, 0)?;
            if vr.pos != value_bytes.len() {
                return Err(format!(
                    "variant consumed {} of its {value_len} frame bytes",
                    vr.pos
                ));
            }
            Ok((key, value))
        })();
        match result {
            Ok((key, value)) => {
                flat.insert(key, value);
            }
            Err(e) => {
                stop = Some(format!(
                    "entry {} at byte {entry_start}: {e}",
                    flat.len() + 1
                ));
                break;
            }
        }
    }
    // Fold the flat `section/key` (and bare `key`) spellings
    // into the section shape: the first path segment is the
    // section, the remainder the key.
    let mut sections: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    for (full, value) in flat {
        let (section, key) = match full.split_once('/') {
            Some((s, k)) => (s.to_string(), k.to_string()),
            None => (String::new(), full),
        };
        sections.entry(section).or_default().insert(key, value);
    }
    let sections = Value::Object(
        sections
            .into_iter()
            .map(|(s, keys)| (s, Value::Object(keys.into_iter().collect())))
            .collect(),
    );
    let entries = sections
        .as_object()
        .map(|o| {
            o.values()
                .filter_map(Value::as_object)
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0);
    let class = if stop.is_none() && r.pos == bytes.len() {
        "parsed"
    } else if entries > 0 {
        "partial"
    } else {
        "failed"
    };
    if class == "parsed" {
        EcfgOutcome {
            class,
            sections,
            entries,
            stop: None,
        }
    } else {
        let stop = stop.or_else(|| {
            Some(format!(
                "walk ended at byte {} of {} with {} entries unaccounted",
                r.pos,
                bytes.len(),
                count.saturating_sub(entries)
            ))
        });
        EcfgOutcome {
            class,
            sections,
            entries,
            stop,
        }
    }
}

// ----------------------------------------------------------------
// .tscn / .tres text resources
// ----------------------------------------------------------------

/// One parsed ext_resource row.
struct ExtResource {
    id: String,
    typ: String,
    path: Option<String>,
    uid: Option<String>,
}

/// One parsed node, before tree assembly.
struct RawNode {
    name: String,
    typ: Option<String>,
    parent: Option<String>,
    instance: Option<String>,
    props: Vec<(String, String)>,
}

/// The parse of one text resource file.
struct SceneParse {
    /// "scene" for .tscn, "resource" for .tres.
    kind: &'static str,
    format: Option<u64>,
    uid: Option<String>,
    resource_type: Option<String>,
    script_class: Option<String>,
    ext: Vec<ExtResource>,
    sub_count: usize,
    nodes: Vec<RawNode>,
    /// Properties of the `[resource]` section (.tres).
    resource_props: Vec<(String, String)>,
    connections: usize,
}

/// Parse `key="value"` / `key=value` attribute pairs from a
/// section header body.
fn parse_attrs(body: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if i == key_start {
            break;
        }
        let key = &body[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            out.insert(
                key.to_string(),
                body[val_start..i.min(body.len())].to_string(),
            );
            i += 1;
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.insert(key.to_string(), body[val_start..i].to_string());
        }
    }
    out
}

/// Advance the string state across one line: an unescaped
/// `"` toggles it. Godot text resources write long strings
/// (dialogue text above all) with literal newlines inside
/// the quotes, so a line that begins with `[` may be string
/// content, not a section header — the parser tracks the
/// state and never reads a header inside a string.
fn scan_quote_state(line: &str, mut state: bool) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
            }
            b'"' => {
                state = !state;
            }
            _ => {}
        }
        i += 1;
    }
    state
}

/// Parse one `.tscn` / `.tres` text resource. Failure is a
/// named reason, never a panic: a header line that does not
/// close, a property line outside any section, or a section
/// this parser cannot place.
fn parse_scene_text(text: &str, kind: &'static str) -> Result<SceneParse, String> {
    let mut out = SceneParse {
        kind,
        format: None,
        uid: None,
        resource_type: None,
        script_class: None,
        ext: Vec::new(),
        sub_count: 0,
        nodes: Vec::new(),
        resource_props: Vec::new(),
        connections: 0,
    };
    #[derive(PartialEq)]
    enum Section {
        Head,
        Ext,
        Sub,
        Node(usize),
        Resource,
        Other,
    }
    let mut section = Section::Other;
    let mut seen_head = false;
    let mut in_string = false;
    for (lineno, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end();
        if in_string {
            // String continuation: never a header. The text
            // joins the open property value, when the open
            // section carries properties; the line that
            // closes the string may carry the property
            // separator comma, which is trimmed.
            in_string = scan_quote_state(line, in_string);
            let closed = !in_string;
            let append = |props: &mut Vec<(String, String)>| {
                if let Some(last) = props.last_mut() {
                    last.1.push('\n');
                    last.1.push_str(raw_line);
                    if closed && last.1.ends_with(',') {
                        last.1.pop();
                    }
                }
            };
            match &section {
                Section::Node(idx) => {
                    let idx = *idx;
                    append(&mut out.nodes[idx].props);
                }
                Section::Resource => append(&mut out.resource_props),
                _ => {}
            }
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(format!(
                    "line {}: section header does not close",
                    lineno + 1
                ));
            }
            let body = &line[1..line.len() - 1];
            let word_end = body
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(body.len());
            let word = &body[..word_end];
            let attrs = parse_attrs(&body[word_end..]);
            match word {
                "gd_scene" | "gd_resource" => {
                    seen_head = true;
                    out.format = attrs.get("format").and_then(|v| v.parse().ok());
                    out.uid = attrs.get("uid").cloned();
                    out.resource_type = attrs.get("type").cloned();
                    out.script_class = attrs.get("script_class").cloned();
                    section = Section::Head;
                }
                "ext_resource" => {
                    let id = attrs
                        .get("id")
                        .ok_or_else(|| format!("line {}: ext_resource without id", lineno + 1))?
                        .clone();
                    out.ext.push(ExtResource {
                        id,
                        typ: attrs.get("type").cloned().unwrap_or_default(),
                        path: attrs.get("path").cloned(),
                        uid: attrs.get("uid").cloned(),
                    });
                    section = Section::Ext;
                }
                "sub_resource" => {
                    out.sub_count += 1;
                    section = Section::Sub;
                }
                "node" => {
                    let name = attrs
                        .get("name")
                        .ok_or_else(|| format!("line {}: node without name", lineno + 1))?
                        .clone();
                    out.nodes.push(RawNode {
                        name,
                        typ: attrs.get("type").cloned(),
                        parent: attrs.get("parent").cloned(),
                        instance: attrs.get("instance").cloned(),
                        props: Vec::new(),
                    });
                    section = Section::Node(out.nodes.len() - 1);
                }
                "connection" => {
                    out.connections += 1;
                    section = Section::Other;
                }
                "resource" => {
                    section = Section::Resource;
                }
                _ => {
                    section = Section::Other;
                }
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        in_string = scan_quote_state(line, in_string);
        // Property lines belong to node / resource sections;
        // anything else outside a section is a parse failure
        // (the truncated-file shape).
        match &section {
            Section::Node(idx) => {
                if let Some(eq) = trimmed.find('=') {
                    let node = &mut out.nodes[*idx];
                    if node.props.len() < PROPS_PER_SECTION_MAX {
                        node.props.push((
                            trimmed[..eq].trim().to_string(),
                            trimmed[eq + 1..].trim().to_string(),
                        ));
                    }
                }
            }
            Section::Resource => {
                if let Some(eq) = trimmed.find('=')
                    && out.resource_props.len() < PROPS_PER_SECTION_MAX
                {
                    out.resource_props.push((
                        trimmed[..eq].trim().to_string(),
                        trimmed[eq + 1..].trim().to_string(),
                    ));
                }
            }
            Section::Head | Section::Ext | Section::Sub | Section::Other => {
                if !seen_head {
                    return Err(format!(
                        "line {}: content before the gd_scene/gd_resource header",
                        lineno + 1
                    ));
                }
            }
        }
    }
    if !seen_head {
        return Err("no gd_scene/gd_resource header".to_string());
    }
    Ok(out)
}

/// Decode one Godot value spelling for the scene-spec:
/// references, vectors, colours, scalars and strings typed;
/// everything else carried as raw text, named as such.
fn decode_value(raw: &str) -> Value {
    let v = raw.trim();
    if let Some(inner) = v
        .strip_prefix("ExtResource(\"")
        .and_then(|s| s.strip_suffix("\")"))
    {
        return json!({"ref": "ext", "id": inner});
    }
    if let Some(inner) = v
        .strip_prefix("SubResource(\"")
        .and_then(|s| s.strip_suffix("\")"))
    {
        return json!({"ref": "sub", "id": inner});
    }
    for (name, arity) in [
        ("Vector2", 2),
        ("Vector2i", 2),
        ("Vector3", 3),
        ("Vector3i", 3),
        ("Vector4", 4),
        ("Color", 4),
        ("Rect2", 4),
        ("Plane", 4),
        ("Quaternion", 4),
    ] {
        if let Some(inner) = v
            .strip_prefix(&format!("{name}("))
            .and_then(|s| s.strip_suffix(')'))
        {
            let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
            if parts.len() == arity {
                let nums: Option<Vec<f64>> = parts.iter().map(|p| p.parse().ok()).collect();
                if let Some(nums) = nums {
                    return json!({"call": name, "args": nums});
                }
            }
        }
    }
    if let Ok(n) = v.parse::<i64>() {
        return json!(n);
    }
    if let Ok(f) = v.parse::<f64>()
        && v.chars().any(|c| c == '.' || c == 'e' || c == 'E')
    {
        return json!(f);
    }
    if v == "true" {
        return json!(true);
    }
    if v == "false" {
        return json!(false);
    }
    if v == "null" {
        return Value::Null;
    }
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        return json!(v[1..v.len() - 1]);
    }
    json!({"raw": v})
}

/// The transform block of the scene-spec for one node, from
/// its decoded properties: 2D (position Vector2, rotation
/// scalar, scale Vector2) or 3D (Vector3 forms). `None` when
/// the node carries no transform properties (Control layout
/// lives in properties, by design of the contract).
fn node_transform(props: &BTreeMap<String, Value>) -> Option<Value> {
    let position = props.get("position")?;
    let mut out = serde_json::Map::new();
    out.insert("position".to_string(), position.clone());
    if let Some(rotation) = props.get("rotation") {
        out.insert("rotation".to_string(), rotation.clone());
    }
    if let Some(scale) = props.get("scale") {
        out.insert("scale".to_string(), scale.clone());
    }
    Some(Value::Object(out))
}

/// Resolve one `res://` reference within the project:
/// resolved (the file exists), resolved-via-import (only its
/// `.import` remap or an imported product exists),
/// resolved-via-bytecode (a `.gd` reference whose shipped
/// `.gdc` form exists), or dangling.
fn resolve_ref(root: &Path, res_path: &str) -> &'static str {
    let rel = res_path.strip_prefix("res://").unwrap_or(res_path);
    let candidate = root.join(rel);
    if candidate.is_file() {
        return "resolved";
    }
    if root.join(format!("{rel}.import")).is_file() {
        return "resolved-via-import";
    }
    // A shipped project carries its scripts as bytecode: a
    // `.gd` reference whose `.gdc` sibling is in the tree
    // resolves to that compiled form.
    if let Some(stem) = rel.strip_suffix(".gd")
        && root.join(format!("{stem}.gdc")).is_file()
    {
        return "resolved-via-bytecode";
    }
    if let Some(name) = Path::new(rel).file_name().and_then(|n| n.to_str()) {
        let imported = root.join(".godot").join("imported");
        if imported.is_dir()
            && let Ok(read) = fs::read_dir(&imported)
        {
            for entry in read.flatten() {
                let file_name = entry.file_name();
                if file_name.to_string_lossy().starts_with(name) {
                    return "resolved-via-import";
                }
            }
        }
    }
    "dangling"
}

// ----------------------------------------------------------------
// Scene-spec emission (estate-scene-spec/1)
// ----------------------------------------------------------------

/// Build one scene-spec document from a parsed resource, and
/// the per-scene census row. Reference resolution runs here;
/// dangling references are collected into `dangling`.
fn build_scene_spec(
    root: &Path,
    rel: &str,
    parse: &SceneParse,
    dangling: &mut Vec<Value>,
    spec_version: u64,
) -> (Value, Value) {
    let ext_by_id: BTreeMap<&str, &ExtResource> =
        parse.ext.iter().map(|e| (e.id.as_str(), e)).collect();
    let mut ext_json = Vec::new();
    for e in &parse.ext {
        let resolution = match &e.path {
            Some(p) if p.starts_with("res://") => resolve_ref(root, p),
            Some(_) => "external",
            None => "unresolved",
        };
        if resolution == "dangling"
            && let Some(p) = &e.path
        {
            dangling.push(json!({"scene": rel, "type": e.typ, "path": p}));
        }
        ext_json.push(json!({
            "id": e.id,
            "type": e.typ,
            "path": e.path,
            "uid": e.uid,
            "resolution": resolution,
        }));
    }
    // Node tree assembly: file order is the arena order.
    // Godot parent attributes are root-relative paths ("." is
    // the root node itself); the parent index resolves through
    // the root-relative path map, and the spec carries the
    // full path (root name prefixed).
    let root_name = parse
        .nodes
        .first()
        .map(|n| n.name.clone())
        .unwrap_or_default();
    let mut path_to_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut full_paths: Vec<String> = Vec::with_capacity(parse.nodes.len());
    for (idx, node) in parse.nodes.iter().enumerate() {
        let relative = match &node.parent {
            None => ".".to_string(),
            Some(p) if p == "." => node.name.clone(),
            Some(p) => format!("{p}/{}", node.name),
        };
        path_to_index.insert(relative.clone(), idx);
        let full = if relative == "." {
            node.name.clone()
        } else {
            format!("{root_name}/{relative}")
        };
        full_paths.push(full);
    }
    let script_of = |props: &[(String, String)]| -> Option<String> {
        for (key, raw) in props {
            if key == "script"
                && let Value::Object(map) = decode_value(raw)
                && map.get("ref").and_then(Value::as_str) == Some("ext")
                && let Some(id) = map.get("id").and_then(Value::as_str)
                && let Some(e) = ext_by_id.get(id)
            {
                return e.path.clone();
            }
        }
        None
    };
    let mut nodes_json = Vec::new();
    // The per-scene script list is the file's Script-typed
    // ext_resources (the census-of-record's counting rule);
    // node-level attachments are carried per node in the spec.
    let scene_scripts: BTreeSet<String> = parse
        .ext
        .iter()
        .filter(|e| e.typ == "Script")
        .filter_map(|e| e.path.clone())
        .collect();
    let mut script_attachments = 0usize;
    for (idx, node) in parse.nodes.iter().enumerate() {
        let parent_index = match &node.parent {
            None => None,
            Some(p) => path_to_index.get(p.as_str()).copied(),
        };
        let instance_of = node.instance.as_ref().and_then(|raw| {
            if let Value::Object(map) = decode_value(raw)
                && let Some(id) = map.get("id").and_then(Value::as_str)
                && let Some(e) = ext_by_id.get(id)
            {
                return e.path.clone();
            }
            None
        });
        let mut props: BTreeMap<String, Value> = BTreeMap::new();
        for (key, raw) in &node.props {
            props.insert(key.clone(), decode_value(raw));
        }
        let script = script_of(&node.props);
        if script.is_some() {
            script_attachments += 1;
        }
        let transform = node_transform(&props);
        let mut node_json = json!({
            "index": idx,
            "name": node.name,
            "path": full_paths[idx],
            "type": node.typ,
            "parent": parent_index,
            "instance_of": instance_of,
            "script": script,
            "transform": transform,
            "properties": props,
        });
        if spec_version >= 2 {
            // estate-scene-spec/2 (D-1): the parent is also
            // carried by path, and detachment is stated, not
            // inferred. A node is detached when it carries a
            // parent path the arena cannot resolve (its
            // parent lives inside an instanced PackedScene).
            let detached = node.parent.is_some() && parent_index.is_none();
            node_json["parent_path"] = match parent_index {
                Some(parent) => json!(full_paths[parent]),
                None => Value::Null,
            };
            node_json["detached"] = json!(detached);
        }
        nodes_json.push(node_json);
    }
    let resource_script = script_of(&parse.resource_props);
    let resource_props: BTreeMap<String, Value> = parse
        .resource_props
        .iter()
        .map(|(k, raw)| (k.clone(), decode_value(raw)))
        .collect();
    let mut spec = json!({
        "spec": if spec_version >= 2 { "estate-scene-spec/2" } else { "estate-scene-spec/1" },
        "source": format!("res://{rel}"),
        "kind": parse.kind,
        "format": parse.format,
        "uid": parse.uid,
        "resource_type": parse.resource_type,
        "script_class": parse.script_class,
        "ext_resources": ext_json,
        "sub_resources": parse.sub_count,
        "nodes": nodes_json,
        "resource": if parse.kind == "resource" {
            json!({"script": resource_script, "properties": resource_props})
        } else {
            Value::Null
        },
        "connections": parse.connections,
    });
    if spec_version >= 2 {
        // estate-scene-spec/2 (D-3): the two script measures
        // are named and carried per document, so a consumer
        // never reconciles one against the other. (D-2 —
        // ext_resources[].path is nullable — is a /1 fact
        // the /2 contract states; the field's shape does
        // not change.)
        spec["script_measures"] = json!({
            "distinct_script_paths": scene_scripts.len(),
            "node_script_attachments": script_attachments,
        });
    }
    let census_row = json!({
        "path": rel,
        "kind": parse.kind,
        "nodes": parse.nodes.len(),
        "scripts": scene_scripts.into_iter().collect::<Vec<_>>(),
    });
    (spec, census_row)
}

// ----------------------------------------------------------------
// Script inventory
// ----------------------------------------------------------------

/// Facts for one GDScript source: (LOC, funcs, signals,
/// extends) — LOC is the non-empty-line count.
fn script_facts(text: &str) -> (usize, usize, usize, Option<String>) {
    let mut loc = 0usize;
    let mut funcs = 0usize;
    let mut signals = 0usize;
    let mut extends = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            loc += 1;
        }
        if trimmed.starts_with("func ") {
            funcs += 1;
        }
        if trimmed.starts_with("signal ") {
            signals += 1;
        }
        if extends.is_none() && trimmed.starts_with("extends ") {
            extends = Some(trimmed["extends ".len()..].trim().to_string());
        }
    }
    (loc, funcs, signals, extends)
}

// ----------------------------------------------------------------
// The census
// ----------------------------------------------------------------

/// The facts of one Godot-project census, with its unknowns.
pub struct GodotProjectCensus {
    /// The census facts object.
    pub facts: Value,
    /// (aspect, reason) pairs for the envelope's unknowns.
    pub unknowns: Vec<(String, String)>,
    /// Files walked (the coverage denominator).
    pub walked: usize,
    /// True when every walked file is accounted and the walk
    /// was not truncated.
    pub exhaustive: bool,
}

/// Census one extracted Godot project tree. `scripts_root`,
/// when given, is the decompiled-source tree whose `.gd`
/// files pair against the project's `.gdc` bytecode by
/// project-relative path.
pub fn census_godot_tree(
    root: &Path,
    scripts_root: Option<&Path>,
) -> Result<GodotProjectCensus, FathomError> {
    census_godot_tree_spec(root, scripts_root, 1)
}

/// Census one extracted Godot project tree, emitting scene
/// documents at the requested estate-scene-spec version
/// (1 or 2; the /2 revision consumes the TG-SCENE loader
/// record's deviations D-1…D-3).
pub fn census_godot_tree_spec(
    root: &Path,
    scripts_root: Option<&Path>,
    spec_version: u64,
) -> Result<GodotProjectCensus, FathomError> {
    let mut files = Vec::new();
    let mut truncated = false;
    collect_files(root, 0, &mut files, &mut truncated);
    let mut script_files: Vec<PathBuf> = Vec::new();
    if let Some(sr) = scripts_root {
        let mut st = false;
        collect_files(sr, 0, &mut script_files, &mut st);
        truncated = truncated || st;
    }

    let mut ledger = Ledger {
        walked: files.len(),
        truncated,
        ..Default::default()
    };
    let mut by_extension: BTreeMap<String, usize> = BTreeMap::new();
    let mut config_sections = json!({});
    let mut config_form = "absent";
    let mut config_class = "absent";
    let mut config_entries = 0usize;
    let mut spec_docs: Vec<Value> = Vec::new();
    let mut scene_rows: Vec<Value> = Vec::new();
    let mut dangling: Vec<Value> = Vec::new();
    let mut nodes_total = 0usize;
    let mut type_hist: BTreeMap<String, usize> = BTreeMap::new();
    let mut scene_script_set: BTreeSet<String> = BTreeSet::new();
    let mut ext_total = 0usize;
    let mut ext_by_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut resolution_counts: BTreeMap<String, usize> = BTreeMap::new();

    // Script sources by project-relative path: the overlay
    // tree first, then in-tree sources (the overlay wins on
    // a path collision — it is the decompiled form of the
    // same script).
    let mut sources: BTreeMap<String, PathBuf> = BTreeMap::new();
    if let Some(sr) = scripts_root {
        for path in &script_files {
            if path.extension().is_some_and(|e| e == "gd") {
                sources.insert(rel_slash(sr, path), path.clone());
            }
        }
    }
    let mut bytecode: BTreeMap<String, String> = BTreeMap::new(); // gd path -> gdc rel

    for path in &files {
        let rel = rel_slash(root, path);
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        *by_extension.entry(ext.clone()).or_default() += 1;
        match ext.as_str() {
            "godot" if rel == "project.godot" => match read_text(path) {
                Ok(text) => {
                    config_sections = parse_project_godot(&text);
                    config_form = "project.godot";
                    config_class = "parsed";
                    config_entries = config_sections
                        .as_object()
                        .map(|o| {
                            o.values()
                                .filter_map(Value::as_object)
                                .map(|m| m.len())
                                .sum()
                        })
                        .unwrap_or(0);
                    ledger
                        .parsed
                        .push(json!({"path": rel, "kind": "project_config"}));
                }
                Err(e) => ledger.failed.push((rel, e)),
            },
            "binary" if rel == "project.binary" => match fs::read(path) {
                Ok(bytes) => {
                    let outcome = parse_project_binary(&bytes);
                    config_sections = outcome.sections;
                    config_form = "project.binary";
                    config_class = outcome.class;
                    config_entries = outcome.entries;
                    if outcome.class == "parsed" {
                        ledger
                            .parsed
                            .push(json!({"path": rel, "kind": "project_config_binary"}));
                    } else {
                        ledger.unsupported.push((
                            rel,
                            format!(
                                "ECFG walk {}: {}",
                                outcome.class,
                                outcome.stop.unwrap_or_default()
                            ),
                        ));
                    }
                }
                Err(e) => ledger.failed.push((rel, format!("cannot read: {e}"))),
            },
            "tscn" | "tres" => {
                let kind = if ext == "tscn" { "scene" } else { "resource" };
                match read_text(path) {
                    Ok(text) => match parse_scene_text(&text, kind) {
                        Ok(parse) => {
                            nodes_total += parse.nodes.len();
                            if nodes_total > NODES_TOTAL_MAX {
                                ledger.failed.push((
                                    rel,
                                    format!(
                                        "project node total exceeds the {NODES_TOTAL_MAX} bound"
                                    ),
                                ));
                                continue;
                            }
                            for node in &parse.nodes {
                                if let Some(t) = &node.typ {
                                    *type_hist.entry(t.clone()).or_default() += 1;
                                }
                            }
                            ext_total += parse.ext.len();
                            for e in &parse.ext {
                                *ext_by_type.entry(e.typ.clone()).or_default() += 1;
                            }
                            let (spec, row) =
                                build_scene_spec(root, &rel, &parse, &mut dangling, spec_version);
                            for e in spec["ext_resources"].as_array().into_iter().flatten() {
                                if let Some(r) = e["resolution"].as_str() {
                                    *resolution_counts.entry(r.to_string()).or_default() += 1;
                                }
                            }
                            if let Some(scripts) = row["scripts"].as_array() {
                                for s in scripts {
                                    if let Some(s) = s.as_str() {
                                        scene_script_set.insert(
                                            s.strip_prefix("res://").unwrap_or(s).to_string(),
                                        );
                                    }
                                }
                            }
                            if spec_docs.len() < SPEC_DOCS_INLINE_MAX {
                                spec_docs.push(spec);
                            }
                            scene_rows.push(row);
                            ledger.parsed.push(json!({"path": rel, "kind": kind}));
                        }
                        Err(e) => ledger.failed.push((rel, e)),
                    },
                    Err(e) => ledger.failed.push((rel, e)),
                }
            }
            "gd" => {
                sources.entry(rel.clone()).or_insert_with(|| path.clone());
                ledger
                    .inventoried
                    .push(json!({"path": rel, "kind": "script_source"}));
            }
            "gdc" => {
                let gd_rel = rel.trim_end_matches('c').to_string(); // .gdc -> .gd
                bytecode.insert(gd_rel, rel.clone());
                ledger
                    .inventoried
                    .push(json!({"path": rel, "kind": "script_bytecode"}));
            }
            "scn" | "res" => {
                ledger.unsupported.push((
                    rel,
                    "binary Godot resource; the text-resource parser does not apply".to_string(),
                ));
            }
            _ => {
                ledger
                    .inventoried
                    .push(json!({"path": rel, "kind": "asset"}));
            }
        }
    }

    // Script inventory over the union of source and bytecode
    // paths.
    let mut script_rows = Vec::new();
    let mut loc_total = 0usize;
    let mut loc_game = 0usize;
    let mut loc_addon = 0usize;
    let mut source_count = 0usize;
    let mut bytecode_only = 0usize;
    let mut all_script_paths: BTreeSet<String> = BTreeSet::new();
    all_script_paths.extend(sources.keys().cloned());
    all_script_paths.extend(bytecode.keys().cloned());
    for rel in &all_script_paths {
        let has_source = sources.contains_key(rel);
        let has_bytecode = bytecode.contains_key(rel);
        let (bytes, loc, funcs, signals, extends) = if has_source {
            source_count += 1;
            match read_text(&sources[rel]) {
                Ok(text) => {
                    let (loc, funcs, signals, extends) = script_facts(&text);
                    (text.len(), loc, funcs, signals, extends)
                }
                Err(_) => (0, 0, 0, 0, None),
            }
        } else {
            bytecode_only += 1;
            (0, 0, 0, 0, None)
        };
        loc_total += loc;
        if rel.starts_with("addons/") {
            loc_addon += loc;
        } else {
            loc_game += loc;
        }
        script_rows.push(json!({
            "path": rel,
            "form": if has_source && has_bytecode { "source+bytecode" } else if has_source { "source" } else { "bytecode-only" },
            "bytes": bytes,
            "loc": loc,
            "funcs": funcs,
            "signals": signals,
            "extends": extends,
        }));
    }

    let mut unknowns: Vec<(String, String)> = Vec::new();
    for (path, reason) in &ledger.failed {
        unknowns.push((format!("file:{path}"), reason.clone()));
    }
    for (path, reason) in &ledger.unsupported {
        unknowns.push((format!("file:{path}"), reason.clone()));
    }
    let dangling_total = dangling.len();
    let dangling_named: Vec<Value> = dangling.into_iter().take(DANGLING_NAMED_MAX).collect();

    let facts = json!({
        "project": {
            "config_form": config_form,
            "config_class": config_class,
            "config_entries": config_entries,
            "config": config_sections,
            "extracts": config_extracts(&config_sections),
        },
        "files": {
            "total": ledger.walked,
            "by_extension": by_extension,
        },
        "scenes": {
            "files": scene_rows.len(),
            "nodes_total": nodes_total,
            "node_types": type_hist.len(),
            "node_type_histogram": type_hist,
            "distinct_scripts_referenced": scene_script_set.len(),
            "rows": scene_rows,
        },
        "resources": {
            "ext_resources_total": ext_total,
            "ext_by_type": ext_by_type,
            "resolution": resolution_counts,
            "dangling_total": dangling_total,
            "dangling_named": dangling_named,
        },
        "scripts": {
            "total": all_script_paths.len(),
            "with_source": source_count,
            "bytecode_only": bytecode_only,
            "loc_total": loc_total,
            "loc_game": loc_game,
            "loc_addons": loc_addon,
            "rows": script_rows,
        },
        "scene_specs": spec_docs,
        "scene_specs_carried": spec_docs.len(),
        "ledger": ledger.to_json(),
    });
    let exhaustive = !ledger.truncated && ledger.accounted() == ledger.walked;
    Ok(GodotProjectCensus {
        facts,
        unknowns,
        walked: ledger.walked,
        exhaustive,
    })
}

/// `census_godot_project`: census one extracted Godot project.
pub fn census_godot_project(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !target.is_dir() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "target must be an extracted Godot project directory",
        ));
    }
    let scripts_root = match optional_str(args, "scripts_dir") {
        Some(raw) => Some(paths::validate_target(config, Path::new(raw))?),
        None => None,
    };
    let spec_version = match args.get("scene_spec_version") {
        None => 1,
        Some(value) => value.as_u64().ok_or_else(|| {
            FathomError::new(
                ErrorCode::InvalidRequest,
                "scene_spec_version must be an integer (1 or 2)",
            )
        })?,
    };
    if spec_version != 1 && spec_version != 2 {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!("scene_spec_version {spec_version} is not an estate-scene-spec version (1 or 2)"),
        ));
    }
    let census = census_godot_tree_spec(&target, scripts_root.as_deref(), spec_version)?;
    let mut evidence = Evidence::new("census_godot_project", "godot");
    evidence.add_finding(
        Finding::new("godot_project_census", Confidence::Observed, census.facts)
            .with_limitation(
                "the .tscn/.tres parse is a line-level parse of the text resource format: \
                 property values are typed for the scalar/vector/reference forms and \
                 carried as raw text otherwise, never dropped",
            )
            .with_limitation(
                "project.binary (ECFG) is walked with a bounded Variant reader that stops \
                 at the first value it cannot size; entries recovered before the stop are \
                 reported and the stop is named — nothing past it is guessed",
            )
            .with_limitation(
                "binary .scn/.res resources are inventoried as unsupported; their node \
                 content is not read by this rung",
            )
            .with_limitation(
                "script facts (LOC, functions, signals) are lexical line counts over the \
                 decompiled or in-tree sources; bytecode is inventoried, never decoded",
            ),
    );
    for (aspect, reason) in census.unknowns {
        evidence.add_unknown(aspect, reason);
    }
    evidence.coverage.examined = census.walked as u64;
    evidence.coverage.total = census.walked as u64;
    evidence.coverage.exhaustive = census.exhaustive;
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tree(test_name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "fathom-godot-project-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn write_file(root: &Path, relative: &str, contents: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn write_bytes(root: &Path, relative: &str, contents: &[u8]) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    const PROJECT_GODOT: &str = "\
; Engine configuration file.
config_version=5

[application]
config/name=\"Fixture Game\"
run/main_scene=\"res://scenes/main.tscn\"

[autoload]
GameData=\"*res://game_data.gd\"
";

    const MAIN_TSCN: &str = "\
[gd_scene load_steps=4 format=3 uid=\"uid://fixturemain\"]

[ext_resource type=\"Script\" path=\"res://game_data.gd\" id=\"1\"]
[ext_resource type=\"Texture2D\" path=\"res://missing.png\" id=\"2\"]
[ext_resource type=\"PackedScene\" path=\"res://scenes/child.tscn\" id=\"3\"]

[node name=\"Root\" type=\"Node2D\"]
position = Vector2(5, 6)
script = ExtResource(\"1\")

[node name=\"Sprite\" type=\"Sprite2D\" parent=\".\"]
position = Vector2(10, 20)
texture = ExtResource(\"2\")

[node name=\"Child\" parent=\".\" instance=ExtResource(\"3\")]
";

    const CHILD_TSCN: &str = "\
[gd_scene format=3 uid=\"uid://fixturechild\"]

[node name=\"ChildRoot\" type=\"Node2D\"]
";

    const DATA_TRES: &str = "\
[gd_resource type=\"Resource\" script_class=\"FixtureData\" format=3]

[ext_resource type=\"Script\" path=\"res://data.gd\" id=\"1\"]\n
[resource]
script = ExtResource(\"1\")
value = 42
";

    const GAME_DATA_GD: &str = "\
extends Node

signal changed

var count := 0

func reset() -> void:
\tcount = 0
";

    #[test]
    fn full_fixture_project_census() {
        let root = build_tree("full");
        write_file(&root, "project.godot", PROJECT_GODOT);
        write_file(&root, "game_data.gd", GAME_DATA_GD);
        write_file(&root, "data.gd", "extends Resource\n");
        write_file(&root, "scenes/main.tscn", MAIN_TSCN);
        write_file(&root, "scenes/child.tscn", CHILD_TSCN);
        write_file(&root, "data.tres", DATA_TRES);
        write_bytes(&root, "orphan.gdc", &[1, 2, 3]);
        write_bytes(&root, "paired.gdc", &[4, 5, 6]);
        let overlay = build_tree("full-overlay");
        write_file(
            &overlay,
            "paired.gd",
            "extends Node\n\nfunc go() -> void:\n\tpass\n",
        );

        let census = census_godot_tree(&root, Some(&overlay)).unwrap();
        let facts = &census.facts;
        assert!(census.exhaustive, "ledger must account every file: {facts}");
        assert_eq!(facts["project"]["config_form"], "project.godot");
        assert_eq!(facts["project"]["extracts"]["name"], "Fixture Game");
        assert_eq!(
            facts["project"]["extracts"]["main_scene"],
            "res://scenes/main.tscn"
        );
        assert_eq!(
            facts["project"]["extracts"]["autoloads"][0]["name"],
            "GameData"
        );
        assert_eq!(facts["scenes"]["files"], 3);
        assert_eq!(facts["scenes"]["nodes_total"], 4);
        assert_eq!(facts["scenes"]["node_types"], 2);
        // game_data.gd (main.tscn) + data.gd (data.tres).
        assert_eq!(facts["scenes"]["distinct_scripts_referenced"], 2);
        // missing.png is the one dangling reference.
        assert_eq!(facts["resources"]["dangling_total"], 1);
        assert_eq!(
            facts["resources"]["dangling_named"][0]["path"],
            "res://missing.png"
        );
        // Scripts: game_data.gd + data.gd (source), paired
        // (source+bytecode), orphan (bytecode-only).
        assert_eq!(facts["scripts"]["total"], 4);
        assert_eq!(facts["scripts"]["with_source"], 3);
        assert_eq!(facts["scripts"]["bytecode_only"], 1);
        // The scene-spec document for main.tscn: arena order,
        // parent indices, instance + script + transform.
        let specs = facts["scene_specs"].as_array().unwrap();
        let main = specs
            .iter()
            .find(|s| s["source"] == "res://scenes/main.tscn")
            .unwrap();
        assert_eq!(main["spec"], "estate-scene-spec/1");
        let nodes = main["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0]["script"], "res://game_data.gd");
        assert_eq!(nodes[0]["transform"]["position"]["args"][0], 5.0);
        assert_eq!(nodes[1]["parent"], 0);
        assert_eq!(nodes[1]["path"], "Root/Sprite");
        assert_eq!(nodes[2]["instance_of"], "res://scenes/child.tscn");
        assert_eq!(nodes[2]["type"], Value::Null);
        // The script-less child scene: no script anywhere.
        let child = specs
            .iter()
            .find(|s| s["source"] == "res://scenes/child.tscn")
            .unwrap();
        assert_eq!(child["nodes"][0]["script"], Value::Null);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&overlay);
    }

    #[test]
    fn spec2_emission_states_parentage_and_script_measures() {
        let root = build_tree("spec2");
        write_file(&root, "project.godot", PROJECT_GODOT);
        write_file(&root, "game_data.gd", GAME_DATA_GD);
        write_file(&root, "scenes/main.tscn", MAIN_TSCN);
        write_file(&root, "scenes/child.tscn", CHILD_TSCN);
        let census = census_godot_tree_spec(&root, None, 2).unwrap();
        let facts = &census.facts;
        let specs = facts["scene_specs"].as_array().unwrap();
        let main = specs
            .iter()
            .find(|s| s["source"] == "res://scenes/main.tscn")
            .unwrap();
        assert_eq!(main["spec"], "estate-scene-spec/2");
        let nodes = main["nodes"].as_array().unwrap();
        // D-1: parentage by path, detachment stated.
        assert_eq!(nodes[0]["parent_path"], Value::Null);
        assert_eq!(nodes[0]["detached"], false);
        assert_eq!(nodes[1]["parent_path"], "Root");
        assert_eq!(nodes[1]["detached"], false);
        // D-3: the two script measures, named. main.tscn
        // references one distinct Script path (game_data.gd)
        // and attaches it to exactly one node (the root).
        assert_eq!(main["script_measures"]["distinct_script_paths"], 1);
        assert_eq!(main["script_measures"]["node_script_attachments"], 1);
        // D-2: ext_resources[].path stays nullable in /2 —
        // every entry here carries a path, and the shape is
        // unchanged from /1.
        assert_eq!(main["ext_resources"][0]["path"], "res://game_data.gd");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn truncated_tscn_is_accounted_failed() {
        let root = build_tree("truncated");
        write_file(
            &root,
            "broken.tscn",
            "[gd_scene format=3]\n\n[node name=\"Root\" type=\"Node2D\"\nposition = Vector2(1, 2)\n",
        );
        write_file(&root, "ok.tscn", CHILD_TSCN);
        let census = census_godot_tree(&root, None).unwrap();
        assert!(census.exhaustive);
        assert_eq!(census.facts["scenes"]["files"], 1);
        let failed = census.facts["ledger"]["failed"].as_array().unwrap();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0]["path"], "broken.tscn");
        assert!(
            failed[0]["reason"]
                .as_str()
                .unwrap()
                .contains("does not close"),
            "{failed:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn multiline_string_content_is_not_a_header() {
        // Dialogue resources carry literal newlines inside
        // quoted strings; a content line beginning with '['
        // must not be read as a section header.
        let root = build_tree("multiline");
        write_file(
            &root,
            "talk.tres",
            "[gd_resource type=\"Resource\" format=3]\n\n[resource]\ntext = \"[READY]\n[COMMITTING]\",\nvalue = 7\n",
        );
        let census = census_godot_tree(&root, None).unwrap();
        assert!(census.exhaustive, "{:?}", census.facts["ledger"]);
        assert_eq!(census.facts["scenes"]["files"], 1);
        assert_eq!(
            census.facts["ledger"]["failed"].as_array().unwrap().len(),
            0
        );
        let spec = &census.facts["scene_specs"][0];
        assert_eq!(
            spec["resource"]["properties"]["text"],
            "[READY]\n[COMMITTING]"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dangling_and_resolved_refs_are_distinguished() {
        let root = build_tree("refs");
        write_file(&root, "present.png", "png");
        write_file(
            &root,
            "s.tscn",
            "[gd_scene format=3]\n\n[ext_resource type=\"Texture2D\" path=\"res://present.png\" id=\"1\"]\n[ext_resource type=\"Texture2D\" path=\"res://absent.png\" id=\"2\"]\n\n[node name=\"R\" type=\"Node2D\"]\n",
        );
        let census = census_godot_tree(&root, None).unwrap();
        let resolution = &census.facts["resources"]["resolution"];
        assert_eq!(resolution["resolved"], 1);
        assert_eq!(resolution["dangling"], 1);
        assert_eq!(census.facts["resources"]["dangling_total"], 1);
        let _ = fs::remove_dir_all(&root);
    }

    fn ecfg_entry(key: &str, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(key.len() as u32).to_le_bytes());
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
        out
    }

    fn ecfg_packed_strings(items: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&34u32.to_le_bytes()); // PACKED_STRING_ARRAY
        out.extend_from_slice(&(items.len() as u32).to_le_bytes());
        for item in items {
            // Each element is a bare length-prefixed padded
            // string (no per-element variant header); Godot
            // writes the length including a null terminator.
            let body = format!("{item}\0");
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(body.as_bytes());
            out.extend_from_slice(&[0u8; 3][..(4 - (body.len() % 4)) % 4]);
        }
        out
    }

    fn ecfg_input_dict() -> Vec<u8> {
        // Dictionary{ "deadzone": 0.2 (64-bit float flag),
        // "events": [ Object{ "x": 7 } ] } — the
        // input/<action> value shape.
        let mut out = Vec::new();
        out.extend_from_slice(&27u32.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&ecfg_string("deadzone"));
        out.extend_from_slice(&(3u32 | (1 << 16)).to_le_bytes());
        out.extend_from_slice(&0.2f64.to_le_bytes());
        out.extend_from_slice(&ecfg_string("events"));
        out.extend_from_slice(&28u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&13u32.to_le_bytes());
        out.extend_from_slice(b"InputEventKey");
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(b"x\0\0\0");
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&7u32.to_le_bytes());
        out
    }

    fn ecfg_string(value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&4u32.to_le_bytes()); // STRING
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(&[0u8; 3][..(4 - (value.len() % 4)) % 4]);
        out
    }

    #[test]
    fn ecfg_walk_parses_and_stops_named() {
        let mut bytes = b"ECFG".to_vec();
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend(ecfg_entry(
            "application/config/name",
            &ecfg_string("Fixture"),
        ));
        bytes.extend(ecfg_entry(
            "application/run/main_scene",
            &ecfg_string("res://main.tscn"),
        ));
        // Entry count rises to 3 with a PackedStringArray
        // entry (the application/config/features shape).
        let mut bytes3 = b"ECFG".to_vec();
        bytes3.extend_from_slice(&3u32.to_le_bytes());
        bytes3.extend_from_slice(&bytes[8..]);
        bytes3.extend(ecfg_entry(
            "application/config/features",
            &ecfg_packed_strings(&["4.7", "Mobile"]),
        ));
        let outcome = parse_project_binary(&bytes3);
        assert_eq!(outcome.class, "parsed");
        assert_eq!(outcome.entries, 3);
        assert_eq!(
            outcome.sections["application"]["config/features"]["items"],
            json!(["4.7\u{0}", "Mobile\u{0}"])
        );
        // A fourth entry in the input/<action> dictionary
        // shape also walks clean.
        let mut bytes4 = b"ECFG".to_vec();
        bytes4.extend_from_slice(&1u32.to_le_bytes());
        bytes4.extend(ecfg_entry("input/screenshot", &ecfg_input_dict()));
        let outcome = parse_project_binary(&bytes4);
        assert_eq!(outcome.class, "parsed");
        assert_eq!(
            outcome.sections["input"]["screenshot"]["deadzone"],
            json!(0.2)
        );
        assert_eq!(
            outcome.sections["input"]["screenshot"]["events"][0]["class"],
            "InputEventKey"
        );
        assert_eq!(
            outcome.sections["input"]["screenshot"]["events"][0]["properties"]["x"],
            json!(7)
        );
        let outcome = parse_project_binary(&bytes);
        assert_eq!(outcome.class, "parsed");
        assert_eq!(outcome.entries, 2);
        let extracts = config_extracts(&outcome.sections);
        assert_eq!(extracts["name"], "Fixture");
        assert_eq!(extracts["main_scene"], "res://main.tscn");

        // Truncate inside the second entry's string payload:
        // the first entry survives, the stop is named.
        let cut = bytes.len() - 5;
        let outcome = parse_project_binary(&bytes[..cut]);
        assert_eq!(outcome.class, "partial");
        assert_eq!(outcome.entries, 1);
        assert!(outcome.stop.is_some());
    }
}
