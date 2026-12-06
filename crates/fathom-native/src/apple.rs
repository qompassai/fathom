// Provenance: mechanism adapted from storytold/craft-anything
// (crates/formats/src/{plist,keyed_archive,nib,car,macho,codesign,swift}.rs)
// and storytold/craft-libs (crates/plist), commit
// bb3209f684b1c46c7bb03a7786a9bef06c02738a, dual-licensed MIT OR
// Apache-2.0; Apache-2.0 elected (see NOTICE). The BinaryPlist reader,
// keyed-archive projection, NIBArchive reader, BOM/.car reader, ObjC2
// and Swift-5 metadata walks in this file are a clean implementation
// in fathom idiom of those documented format mechanisms, written for
// this rung and proven against planted fixtures and llvm-objdump
// ground truth (ITEM 5, craft-anything adoption programme). Mach-O
// container facts reuse goblin through `inspect_binary_layout`; this
// module adds the metadata surfaces goblin does not decode. No
// docs/brand/ material was carried across (trademark, not licensed).
//
//! Apple census rung (SPEC Apple wing): BinaryPlist + XML plist
//! decoding, NSKeyedArchiver projection, NIB decode (NIBArchive and
//! keyed-archive encodings), compiled asset catalogs (.car BOM
//! stores), and Mach-O metadata beyond the goblin layout surface:
//! fat slices, load-command inventory, code-signature detail, ObjC2
//! classes/protocols/methods/ivars/properties, and Swift 5 type and
//! protocol descriptors plus demangled Swift symbols.
//!
//! Every parser is fail-closed: a truncated or inconsistent input is
//! an error finding, never a partial hallucination. Bounds, counts
//! and recursion are capped before allocation.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

type AResult<T> = Result<T, String>;

const MAX_OBJECTS: usize = 1_000_000;
const MAX_DEPTH: usize = 128;
const MAX_LISTED: usize = 4096;

// ---------------------------------------------------------------------------
// Plist value model

#[derive(Debug, Clone, PartialEq)]
pub enum PVal {
    Null,
    Bool(bool),
    Int(i128),
    Real(f64),
    Str(String),
    Data(Vec<u8>),
    /// Seconds since 2001-01-01T00:00:00Z.
    Date(f64),
    Uid(u64),
    Array(Vec<PVal>),
    Dict(Vec<(String, PVal)>),
}

impl PVal {
    pub fn get(&self, key: &str) -> Option<&PVal> {
        match self {
            PVal::Dict(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PVal::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn to_json(&self) -> Value {
        match self {
            PVal::Null => Value::Null,
            PVal::Bool(b) => json!(b),
            PVal::Int(i) => {
                if let Ok(v) = i64::try_from(*i) {
                    json!(v)
                } else if let Ok(v) = u64::try_from(*i) {
                    json!(v)
                } else {
                    json!(i.to_string())
                }
            }
            PVal::Real(f) => serde_json::Number::from_f64(*f).map_or(Value::Null, Value::Number),
            PVal::Str(s) => json!(s),
            PVal::Data(d) => json!({"$data_base64": base64_encode(d)}),
            PVal::Date(f) => json!({"$date_seconds_since_2001": f}),
            PVal::Uid(u) => json!({"$uid": u}),
            PVal::Array(items) => Value::Array(items.iter().map(PVal::to_json).collect()),
            PVal::Dict(entries) => {
                let mut map = serde_json::Map::new();
                for (k, v) in entries {
                    map.insert(k.clone(), v.to_json());
                }
                Value::Object(map)
            }
        }
    }
}

fn base64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn base64_decode(text: &str) -> AResult<Vec<u8>> {
    use base64::Engine;
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|e| format!("invalid base64 in plist data: {e}"))
}

// ---------------------------------------------------------------------------
// Binary plist (bplist00). Clean implementation from the documented
// format: header, object table, offset table, 32-byte trailer.

pub fn parse_plist(data: &[u8]) -> AResult<PVal> {
    if data.starts_with(b"bplist00") {
        parse_bplist(data)
    } else if data.starts_with(b"bplist") {
        Err("unsupported binary plist version".into())
    } else {
        parse_xml_plist(data)
    }
}

struct Bplist<'a> {
    data: &'a [u8],
    offsets: Vec<usize>,
    ref_size: usize,
    top: usize,
}

fn parse_bplist(data: &[u8]) -> AResult<PVal> {
    if data.len() < 8 + 32 {
        return Err("binary plist too short for header and trailer".into());
    }
    let trailer = &data[data.len() - 32..];
    let offset_int_size = usize::from(trailer[6]);
    let ref_size = usize::from(trailer[7]);
    if offset_int_size == 0 || offset_int_size > 8 || ref_size == 0 || ref_size > 8 {
        return Err("binary plist trailer has invalid integer sizes".into());
    }
    let be_u64 = |b: &[u8]| -> u64 { b.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x)) };
    let num_objects = be_u64(&trailer[8..16]);
    let top = be_u64(&trailer[16..24]);
    let offset_table_offset = be_u64(&trailer[24..32]);
    if num_objects == 0 || num_objects > MAX_OBJECTS as u64 {
        return Err(format!("binary plist declares {num_objects} objects"));
    }
    if top >= num_objects {
        return Err("binary plist top object index out of range".into());
    }
    let num = num_objects as usize;
    let oto = usize::try_from(offset_table_offset).map_err(|_| "offset table offset overflow")?;
    let mut offsets = Vec::with_capacity(num);
    for i in 0..num {
        let at = oto
            .checked_add(i.checked_mul(offset_int_size).ok_or("offset overflow")?)
            .ok_or("offset overflow")?;
        let raw = data
            .get(at..at + offset_int_size)
            .ok_or("offset table runs past end of file")?;
        offsets.push(usize::try_from(be_u64(raw)).map_err(|_| "object offset overflow")?);
    }
    let bp = Bplist {
        data,
        offsets,
        ref_size,
        top: top as usize,
    };
    bp.object(bp.top, 0)
}

impl Bplist<'_> {
    fn object(&self, index: usize, depth: usize) -> AResult<PVal> {
        if depth > MAX_DEPTH {
            return Err("binary plist nesting exceeds the depth cap".into());
        }
        let off = *self.offsets.get(index).ok_or("object index out of range")?;
        let marker = *self.data.get(off).ok_or("object offset out of range")?;
        let typ = marker >> 4;
        let info = marker & 0x0f;
        let body = off + 1;
        match typ {
            0x0 => Ok(match info {
                0x0 => PVal::Null,
                0x8 => PVal::Bool(false),
                0x9 => PVal::Bool(true),
                0xf => PVal::Null,
                other => return Err(format!("invalid simple plist marker {other:#x}")),
            }),
            0x1 => Ok(PVal::Int(self.read_int(body, info)?)),
            0x2 => {
                let n = 1usize << info;
                let raw = self.slice(body, n)?;
                let value = match n {
                    4 => f64::from(f32::from_be_bytes(raw.try_into().unwrap())),
                    8 => f64::from_be_bytes(raw.try_into().unwrap()),
                    _ => return Err(format!("invalid real size {n}")),
                };
                Ok(PVal::Real(value))
            }
            0x3 => {
                if info != 3 {
                    return Err("invalid date marker".into());
                }
                let raw = self.slice(body, 8)?;
                Ok(PVal::Date(f64::from_be_bytes(raw.try_into().unwrap())))
            }
            0x4 => {
                let (len, at) = self.read_length(body, info)?;
                Ok(PVal::Data(self.slice(at, len)?.to_vec()))
            }
            0x5 => {
                let (len, at) = self.read_length(body, info)?;
                let raw = self.slice(at, len)?;
                Ok(PVal::Str(String::from_utf8_lossy(raw).into_owned()))
            }
            0x6 => {
                let (len, at) = self.read_length(body, info)?;
                let raw = self.slice(at, len.checked_mul(2).ok_or("string length overflow")?)?;
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                let text: String = char::decode_utf16(units)
                    .collect::<Result<String, _>>()
                    .map_err(|_| "invalid UTF-16 in plist string")?;
                Ok(PVal::Str(text))
            }
            0x8 => {
                let n = usize::from(info) + 1;
                let raw = self.slice(body, n)?;
                let value = raw.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
                Ok(PVal::Uid(value))
            }
            0xa => {
                let (len, at) = self.read_length(body, info)?;
                let mut items = Vec::with_capacity(len.min(MAX_OBJECTS));
                for i in 0..len {
                    let r = self.read_ref(at, i)?;
                    items.push(self.object(r, depth + 1)?);
                }
                Ok(PVal::Array(items))
            }
            0xd => {
                let (len, at) = self.read_length(body, info)?;
                let mut entries = Vec::with_capacity(len.min(MAX_OBJECTS));
                for i in 0..len {
                    let kr = self.read_ref(at, i)?;
                    let vr = self.read_ref(at, len + i)?;
                    let key = match self.object(kr, depth + 1)? {
                        PVal::Str(s) => s,
                        _ => return Err("plist dict key is not a string".into()),
                    };
                    entries.push((key, self.object(vr, depth + 1)?));
                }
                Ok(PVal::Dict(entries))
            }
            other => Err(format!("unknown plist object type {other:#x}")),
        }
    }

    fn slice(&self, at: usize, len: usize) -> AResult<&[u8]> {
        self.data
            .get(at..at.checked_add(len).ok_or("length overflow")?)
            .ok_or_else(|| format!("plist object at {at} (+{len}) runs past end of file"))
    }

    fn read_int(&self, at: usize, info: u8) -> AResult<i128> {
        let n = 1usize << info;
        if n > 16 {
            return Err(format!("invalid int size {n}"));
        }
        let raw = self.slice(at, n)?;
        let mut value: i128 = 0;
        for &b in raw {
            value = (value << 8) | i128::from(b);
        }
        if n == 16 && value >> 127 == 1 {
            value -= 1i128 << 127;
            value -= 1i128 << 127;
        }
        Ok(value)
    }

    fn read_length(&self, at: usize, info: u8) -> AResult<(usize, usize)> {
        if info < 0x0f {
            return Ok((usize::from(info), at));
        }
        let marker = *self.data.get(at).ok_or("length int out of range")?;
        if marker >> 4 != 0x1 {
            return Err("plist long length is not an int object".into());
        }
        let n = 1usize << (marker & 0x0f);
        let value = self.read_int(at + 1, marker & 0x0f)?;
        let len = usize::try_from(value).map_err(|_| "plist length out of range")?;
        if len > MAX_OBJECTS {
            return Err(format!("plist container declares {len} entries"));
        }
        Ok((len, at + 1 + n))
    }

    fn read_ref(&self, base: usize, i: usize) -> AResult<usize> {
        let at = base
            .checked_add(i.checked_mul(self.ref_size).ok_or("ref overflow")?)
            .ok_or("ref overflow")?;
        let raw = self.slice(at, self.ref_size)?;
        let value = raw.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
        usize::try_from(value).map_err(|_| "object reference overflow".into())
    }
}

// ---------------------------------------------------------------------------
// XML plist: deliberately small recursive reader (dict/array/key and
// the scalar element kinds); anything outside that grammar fails
// closed.

pub fn parse_xml_plist(data: &[u8]) -> AResult<PVal> {
    let text = std::str::from_utf8(data).map_err(|_| "plist is neither bplist00 nor UTF-8 XML")?;
    let mut pos = 0usize;
    skip_misc(text, &mut pos);
    if !text[pos..].starts_with("<plist") {
        return Err("XML document has no <plist> root".into());
    }
    pos = text[pos..]
        .find('>')
        .map(|i| pos + i + 1)
        .ok_or("unterminated <plist>")?;
    parse_xml_value(text, &mut pos, 0)
}

fn skip_misc(text: &str, pos: &mut usize) {
    loop {
        let rest = &text[*pos..];
        let trimmed = rest.trim_start();
        *pos += rest.len() - trimmed.len();
        if trimmed.starts_with("<?") {
            match trimmed.find("?>") {
                Some(i) => *pos += i + 2,
                None => return,
            }
        } else if trimmed.starts_with("<!--") {
            match trimmed.find("-->") {
                Some(i) => *pos += i + 3,
                None => return,
            }
        } else if trimmed.starts_with("<!") {
            match trimmed.find('>') {
                Some(i) => *pos += i + 1,
                None => return,
            }
        } else {
            return;
        }
    }
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Read one element starting at or after `pos`; returns tag name, its
/// raw inner content, and whether it was self-closing.
fn read_element(text: &str, pos: &mut usize) -> AResult<(String, String, bool)> {
    skip_misc(text, pos);
    let rest = &text[*pos..];
    if !rest.starts_with('<') || rest.starts_with("</") {
        return Err("expected an XML element".into());
    }
    let gt = rest.find('>').ok_or("unterminated tag")?;
    let tag_inner = &rest[1..gt];
    let self_closing = tag_inner.ends_with('/');
    let tag = tag_inner
        .trim_end_matches('/')
        .trim()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if self_closing {
        *pos += gt + 1;
        return Ok((tag, String::new(), true));
    }
    let content_start = *pos + gt + 1;
    let close = format!("</{tag}>");
    let close_at = text[content_start..]
        .find(&close)
        .ok_or_else(|| format!("missing {close}"))?;
    let content = text[content_start..content_start + close_at].to_string();
    *pos = content_start + close_at + close.len();
    Ok((tag, content, false))
}

fn open_tag(text: &str, pos: &mut usize) -> AResult<(String, bool)> {
    skip_misc(text, pos);
    let rest = &text[*pos..];
    if !rest.starts_with('<') || rest.starts_with("</") {
        return Err("expected an opening tag".into());
    }
    let gt = rest.find('>').ok_or("unterminated tag")?;
    let inner = &rest[1..gt];
    let self_closing = inner.ends_with('/');
    let tag = inner
        .trim_end_matches('/')
        .trim()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    *pos += gt + 1;
    Ok((tag, self_closing))
}

fn parse_xml_value(text: &str, pos: &mut usize, depth: usize) -> AResult<PVal> {
    if depth > MAX_DEPTH {
        return Err("XML plist nesting exceeds the depth cap".into());
    }
    // Peek the tag name.
    skip_misc(text, pos);
    let rest = &text[*pos..];
    if !rest.starts_with('<') {
        return Err("expected an XML plist value".into());
    }
    let gt = rest.find('>').ok_or("unterminated tag")?;
    let tag = rest[1..gt]
        .trim_end_matches('/')
        .trim()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    match tag.as_str() {
        "dict" | "array" => {
            let (_, self_closing) = open_tag(text, pos)?;
            if self_closing {
                return Ok(if tag == "dict" {
                    PVal::Dict(Vec::new())
                } else {
                    PVal::Array(Vec::new())
                });
            }
            let close = format!("</{tag}>");
            if tag == "array" {
                let mut items = Vec::new();
                loop {
                    skip_misc(text, pos);
                    if text[*pos..].starts_with(&close) {
                        *pos += close.len();
                        break;
                    }
                    items.push(parse_xml_value(text, pos, depth + 1)?);
                }
                Ok(PVal::Array(items))
            } else {
                let mut entries = Vec::new();
                loop {
                    skip_misc(text, pos);
                    if text[*pos..].starts_with(&close) {
                        *pos += close.len();
                        break;
                    }
                    let (ktag, ktext, _) = read_element(text, pos)?;
                    if ktag != "key" {
                        return Err(format!("expected <key> in dict, found <{ktag}>"));
                    }
                    let value = parse_xml_value(text, pos, depth + 1)?;
                    entries.push((xml_unescape(ktext.trim()), value));
                }
                Ok(PVal::Dict(entries))
            }
        }
        "string" => {
            let (_, content, _) = read_element(text, pos)?;
            Ok(PVal::Str(xml_unescape(&content)))
        }
        "integer" => {
            let (_, content, _) = read_element(text, pos)?;
            content
                .trim()
                .parse::<i128>()
                .map(PVal::Int)
                .map_err(|_| "bad <integer>".into())
        }
        "real" => {
            let (_, content, _) = read_element(text, pos)?;
            content
                .trim()
                .parse::<f64>()
                .map(PVal::Real)
                .map_err(|_| "bad <real>".into())
        }
        "true" => {
            read_element(text, pos)?;
            Ok(PVal::Bool(true))
        }
        "false" => {
            read_element(text, pos)?;
            Ok(PVal::Bool(false))
        }
        "data" => {
            let (_, content, _) = read_element(text, pos)?;
            Ok(PVal::Data(base64_decode(&xml_unescape(&content))?))
        }
        "date" => {
            let (_, content, _) = read_element(text, pos)?;
            Ok(PVal::Str(content.trim().to_string()))
        }
        other => Err(format!("unsupported XML plist element <{other}>")),
    }
}

// ---------------------------------------------------------------------------
// NSKeyedArchiver: $objects table with UID references projected into a
// tree. Each object expands once; later references and cycles become
// {"$ref": index}, so the projection is linear in the archive size.

pub struct KeyedArchive {
    pub archiver: String,
    pub version: Option<i128>,
    pub top: Vec<(String, u64)>,
    pub objects: Vec<PVal>,
}

pub fn uid_of(v: &PVal) -> Option<u64> {
    match v {
        PVal::Uid(u) => Some(*u),
        PVal::Dict(d) if d.len() == 1 => {
            d.first()
                .filter(|(k, _)| k == "CF$UID")
                .and_then(|(_, val)| match val {
                    PVal::Int(i) => u64::try_from(*i).ok(),
                    _ => None,
                })
        }
        _ => None,
    }
}

pub fn keyed_archive_from_plist(v: &PVal) -> AResult<KeyedArchive> {
    let objects = match v.get("$objects") {
        Some(PVal::Array(items)) => items.clone(),
        _ => return Err("no $objects array (not a keyed archive)".into()),
    };
    let top = match v.get("$top") {
        Some(PVal::Dict(d)) => d
            .iter()
            .filter_map(|(k, val)| uid_of(val).map(|u| (k.clone(), u)))
            .collect::<Vec<_>>(),
        _ => return Err("no $top dictionary (not a keyed archive)".into()),
    };
    if top.is_empty() {
        return Err("keyed archive $top names no object".into());
    }
    for (key, idx) in &top {
        if *idx as usize >= objects.len() {
            return Err(format!("$top entry {key} references missing object {idx}"));
        }
    }
    // Fail closed on dangling references anywhere in the table.
    for (i, obj) in objects.iter().enumerate() {
        let mut refs = Vec::new();
        collect_uids(obj, &mut refs);
        for r in refs {
            if r as usize >= objects.len() {
                return Err(format!("object {i} references missing object {r}"));
            }
        }
    }
    Ok(KeyedArchive {
        archiver: v
            .get("$archiver")
            .and_then(PVal::as_str)
            .unwrap_or("")
            .to_string(),
        version: match v.get("$version") {
            Some(PVal::Int(i)) => Some(*i),
            _ => None,
        },
        top,
        objects,
    })
}

fn collect_uids(v: &PVal, out: &mut Vec<u64>) {
    match v {
        PVal::Uid(u) => out.push(*u),
        PVal::Array(items) => {
            if let Some(u) = uid_of(v) {
                out.push(u);
            }
            for item in items {
                collect_uids(item, out);
            }
        }
        PVal::Dict(entries) => {
            if entries.len() == 1 {
                if let Some(u) = uid_of(v) {
                    out.push(u);
                    return;
                }
            }
            for (_, val) in entries {
                collect_uids(val, out);
            }
        }
        _ => {}
    }
}

impl KeyedArchive {
    pub fn class_name(&self, idx: u64) -> Option<&str> {
        let obj = self.objects.get(usize::try_from(idx).ok()?)?;
        let class_ref = uid_of(obj.get("$class")?)?;
        self.objects
            .get(usize::try_from(class_ref).ok()?)?
            .get("$classname")
            .and_then(PVal::as_str)
    }

    /// Project the $top root into a JSON tree.
    pub fn projection(&self) -> Value {
        let mut expanded = vec![false; self.objects.len()];
        let mut nodes = 0usize;
        let mut out = serde_json::Map::new();
        for (name, idx) in &self.top {
            out.insert(
                name.clone(),
                self.expand(*idx, &mut expanded, &mut nodes, 0),
            );
        }
        Value::Object(out)
    }

    fn expand(&self, idx: u64, expanded: &mut [bool], nodes: &mut usize, depth: usize) -> Value {
        let i = match usize::try_from(idx) {
            Ok(i) if i < self.objects.len() => i,
            _ => return json!({"$missing_ref": idx}),
        };
        if expanded[i] || depth > MAX_DEPTH || *nodes > 500_000 {
            return json!({"$ref": idx});
        }
        expanded[i] = true;
        *nodes += 1;
        let obj = self.objects[i].clone();
        self.expand_value(&obj, expanded, nodes, depth)
    }

    fn expand_value(
        &self,
        v: &PVal,
        expanded: &mut [bool],
        nodes: &mut usize,
        depth: usize,
    ) -> Value {
        if let Some(u) = uid_of(v) {
            return self.expand(u, expanded, nodes, depth + 1);
        }
        match v {
            PVal::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|it| self.expand_value(it, expanded, nodes, depth + 1))
                    .collect(),
            ),
            PVal::Dict(entries) => {
                let mut map = serde_json::Map::new();
                for (k, val) in entries {
                    if k == "$class" {
                        if let Some(u) = uid_of(val) {
                            if let Some(name) = self.class_name_from_ref(u) {
                                map.insert("$class".into(), json!(name));
                                continue;
                            }
                        }
                    }
                    map.insert(
                        k.clone(),
                        self.expand_value(val, expanded, nodes, depth + 1),
                    );
                }
                Value::Object(map)
            }
            other => other.to_json(),
        }
    }

    fn class_name_from_ref(&self, class_ref: u64) -> Option<String> {
        self.objects
            .get(usize::try_from(class_ref).ok()?)?
            .get("$classname")
            .and_then(PVal::as_str)
            .map(str::to_owned)
    }

    /// One census row per object in the table.
    pub fn object_rows(&self) -> Vec<Value> {
        self.objects
            .iter()
            .enumerate()
            .map(|(i, obj)| {
                let (kind, keys) = match obj {
                    PVal::Dict(entries) => (
                        "object",
                        entries.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
                    ),
                    PVal::Array(_) => ("array", Vec::new()),
                    PVal::Str(s) if i == 0 && s == "$null" => ("null", Vec::new()),
                    PVal::Str(_) => ("string", Vec::new()),
                    PVal::Int(_) => ("integer", Vec::new()),
                    PVal::Real(_) => ("real", Vec::new()),
                    PVal::Bool(_) => ("boolean", Vec::new()),
                    PVal::Date(_) => ("date", Vec::new()),
                    PVal::Data(_) => ("data", Vec::new()),
                    PVal::Uid(_) => ("uid", Vec::new()),
                    PVal::Null => ("null", Vec::new()),
                };
                let mut refs = Vec::new();
                collect_uids(obj, &mut refs);
                refs.sort_unstable();
                refs.dedup();
                json!({
                    "index": i,
                    "class": self.class_name(i as u64),
                    "kind": kind,
                    "keys": keys,
                    "references": refs,
                })
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// NIB decode: the NIBArchive binary form (objects/keys/values/classes
// tables with variable-length integers) and keyed-archive nibs, both
// read into one object model.

fn nib_varint(data: &[u8], pos: &mut usize) -> AResult<u64> {
    let mut value: u64 = 0;
    for i in 0..10u32 {
        let b = *data.get(*pos).ok_or("varint runs past end of nib")?;
        *pos += 1;
        if i == 9 && b & 0x7f > 1 {
            return Err("varint overflows u64".into());
        }
        value |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 != 0 {
            return Ok(value);
        }
    }
    Err("varint too long".into())
}

fn nib_table(data: &[u8], at: usize, what: &str) -> AResult<(usize, usize)> {
    let get = |o: usize| -> AResult<u32> {
        data.get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| format!("{what} table header truncated"))
    };
    let n = get(at)? as usize;
    let off = get(at + 4)? as usize;
    if n > 2_000_000 || n > data.len() {
        return Err(format!("nib declares {n} {what}"));
    }
    if off > data.len() {
        return Err(format!("{what} table lies past end of nib"));
    }
    Ok((n, off))
}

#[derive(Clone)]
enum IbValue {
    Int(i64),
    Bool(bool),
    Float(f64),
    Data(Vec<u8>),
    Nil,
    Object(u64),
}

fn ib_json(v: &IbValue) -> Value {
    match v {
        IbValue::Int(i) => json!(i),
        IbValue::Bool(b) => json!(b),
        IbValue::Float(f) => serde_json::Number::from_f64(*f).map_or(Value::Null, Value::Number),
        IbValue::Data(d) => json!({"$data_base64": base64_encode(d)}),
        IbValue::Nil => Value::Null,
        IbValue::Object(o) => json!({"$object": o}),
    }
}

pub fn parse_nib(data: &[u8]) -> AResult<Value> {
    if data.starts_with(b"NIBArchive") {
        parse_nib_archive(data)
    } else {
        let plist = parse_plist(data)?;
        let archive = keyed_archive_from_plist(&plist)
            .map_err(|e| format!("nib is neither NIBArchive nor a keyed archive: {e}"))?;
        let mut objects = Vec::new();
        for (i, obj) in archive.objects.iter().enumerate() {
            if let PVal::Dict(entries) = obj {
                if entries.iter().any(|(k, _)| k == "$classname") {
                    continue;
                }
                let mut values = serde_json::Map::new();
                for (k, v) in entries {
                    if k == "$class" {
                        continue;
                    }
                    values.insert(k.clone(), archive_value_json(&archive, v));
                }
                objects.push(json!({
                    "index": i,
                    "class": archive.class_name(i as u64).unwrap_or(""),
                    "values": values,
                }));
            } else if let PVal::Str(s) = obj {
                if s != "$null" {
                    objects.push(json!({
                        "index": i,
                        "class": "NSString",
                        "values": {"NS.string": s},
                    }));
                }
            }
        }
        Ok(json!({
            "encoding": "keyed-archive",
            "object_count": objects.len(),
            "objects": objects,
        }))
    }
}

fn archive_value_json(archive: &KeyedArchive, v: &PVal) -> Value {
    if let Some(u) = uid_of(v) {
        return json!({"$object": u, "class": archive.class_name(u)});
    }
    match v {
        PVal::Array(items) => Value::Array(
            items
                .iter()
                .map(|it| archive_value_json(archive, it))
                .collect(),
        ),
        PVal::Dict(entries) => {
            let mut map = serde_json::Map::new();
            for (k, val) in entries {
                map.insert(k.clone(), archive_value_json(archive, val));
            }
            Value::Object(map)
        }
        other => other.to_json(),
    }
}

fn parse_nib_archive(data: &[u8]) -> AResult<Value> {
    let u32le = |o: usize| -> AResult<u32> {
        data.get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| "nib header truncated".to_string())
    };
    let format_version = u32le(10)?;
    let coder_version = u32le(14)?;
    let (n_obj, o_obj) = nib_table(data, 18, "objects")?;
    let (n_key, o_key) = nib_table(data, 26, "keys")?;
    let (n_val, o_val) = nib_table(data, 34, "values")?;
    let (n_cls, o_cls) = nib_table(data, 42, "classes")?;

    let mut keys = Vec::with_capacity(n_key);
    let mut p = o_key;
    for _ in 0..n_key {
        let len = nib_varint(data, &mut p)? as usize;
        let raw = data
            .get(p..p + len)
            .ok_or("key name runs past end of nib")?;
        keys.push(String::from_utf8_lossy(raw).into_owned());
        p += len;
    }
    let mut classes = Vec::with_capacity(n_cls);
    let mut p = o_cls;
    for _ in 0..n_cls {
        let len = nib_varint(data, &mut p)? as usize;
        let extra = nib_varint(data, &mut p)? as usize;
        p = p
            .checked_add(extra.checked_mul(4).ok_or("class extra overflow")?)
            .ok_or("class table overflow")?;
        let raw = data
            .get(p..p + len)
            .ok_or("class name runs past end of nib")?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        classes.push(String::from_utf8_lossy(&raw[..end]).into_owned());
        p += len;
    }
    let mut values: Vec<(usize, IbValue)> = Vec::with_capacity(n_val);
    let mut p = o_val;
    for i in 0..n_val {
        let k = nib_varint(data, &mut p)? as usize;
        let ty = *data.get(p).ok_or("value type truncated")?;
        p += 1;
        let need = |p: usize, n: usize| -> AResult<&[u8]> {
            data.get(p..p + n)
                .ok_or_else(|| format!("value {i} truncated"))
        };
        let v = match ty {
            0 => {
                let b = need(p, 1)?[0];
                p += 1;
                IbValue::Int(i64::from(b as i8))
            }
            1 => {
                let b = need(p, 2)?;
                p += 2;
                IbValue::Int(i64::from(i16::from_le_bytes(b.try_into().unwrap())))
            }
            2 => {
                let b = need(p, 4)?;
                p += 4;
                IbValue::Int(i64::from(i32::from_le_bytes(b.try_into().unwrap())))
            }
            3 => {
                let b = need(p, 8)?;
                p += 8;
                IbValue::Int(i64::from_le_bytes(b.try_into().unwrap()))
            }
            4 => IbValue::Bool(true),
            5 => IbValue::Bool(false),
            6 => {
                let b = need(p, 4)?;
                p += 4;
                IbValue::Float(f64::from(f32::from_le_bytes(b.try_into().unwrap())))
            }
            7 => {
                let b = need(p, 8)?;
                p += 8;
                IbValue::Float(f64::from_le_bytes(b.try_into().unwrap()))
            }
            8 => {
                let len = nib_varint(data, &mut p)? as usize;
                let d = need(p, len)?.to_vec();
                p += len;
                IbValue::Data(d)
            }
            9 => IbValue::Nil,
            10 => {
                let b = need(p, 4)?;
                p += 4;
                IbValue::Object(u64::from(u32::from_le_bytes(b.try_into().unwrap())))
            }
            other => return Err(format!("value {i} has unknown type {other}")),
        };
        values.push((k, v));
    }
    let mut objects = Vec::with_capacity(n_obj);
    let mut p = o_obj;
    for i in 0..n_obj {
        let c = nib_varint(data, &mut p)? as usize;
        let start = nib_varint(data, &mut p)? as usize;
        let count = nib_varint(data, &mut p)? as usize;
        let class = classes
            .get(c)
            .cloned()
            .unwrap_or_else(|| format!("#class{c}"));
        let mut vals = serde_json::Map::new();
        match values.get(start..start.saturating_add(count)) {
            Some(slice) => {
                for (k, v) in slice {
                    let name = keys.get(*k).cloned().unwrap_or_else(|| format!("#key{k}"));
                    vals.insert(name, ib_json(v));
                }
            }
            None => {
                return Err(format!(
                    "object {i} value range lies outside the value table"
                ));
            }
        }
        objects.push(json!({"index": i, "class": class, "values": vals}));
    }
    Ok(json!({
        "encoding": "nib-archive",
        "format_version": format_version,
        "coder_version": coder_version,
        "object_count": objects.len(),
        "objects": objects,
    }))
}

// ---------------------------------------------------------------------------
// Mach-O metadata: slices, load commands, code signature, ObjC2 and
// Swift 5 metadata. Container-level facts (segments/sections/symbols
// at layout granularity) remain goblin's surface in
// inspect_binary_layout; the walks below decode what goblin leaves
// as raw section bytes.

#[derive(Clone, Copy, PartialEq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, b: &[u8]) -> u16 {
        match self {
            Endian::Little => u16::from_le_bytes(b.try_into().unwrap()),
            Endian::Big => u16::from_be_bytes(b.try_into().unwrap()),
        }
    }
    fn u32(self, b: &[u8]) -> u32 {
        match self {
            Endian::Little => u32::from_le_bytes(b.try_into().unwrap()),
            Endian::Big => u32::from_be_bytes(b.try_into().unwrap()),
        }
    }
    fn i32(self, b: &[u8]) -> i32 {
        self.u32(b) as i32
    }
    fn u64(self, b: &[u8]) -> u64 {
        match self {
            Endian::Little => u64::from_le_bytes(b.try_into().unwrap()),
            Endian::Big => u64::from_be_bytes(b.try_into().unwrap()),
        }
    }
}

struct Slice<'a> {
    data: &'a [u8],
    base: usize,
    en: Endian,
    is64: bool,
    cpu_type: u32,
    cpu_subtype: u32,
    filetype: u32,
    segments: Vec<(u64, u64, u64)>, // (vmaddr, fileoff, filesize)
    sections: Vec<Section>,
    dylibs: Vec<String>,
    uuid: Option<String>,
    code_signature: Option<(usize, usize)>, // file offset within slice, size
    symbols: Vec<String>,
}

#[derive(Clone)]
struct Section {
    segname: String,
    sectname: String,
    addr: u64,
    size: u64,
    offset: u32,
    flags: u32,
}

impl<'a> Slice<'a> {
    fn bytes(&self, at: usize, len: usize) -> AResult<&'a [u8]> {
        self.data
            .get(at..at.checked_add(len).ok_or("range overflow")?)
            .ok_or_else(|| format!("Mach-O read at {at} (+{len}) runs past end of slice"))
    }
    fn ru32(&self, at: usize) -> AResult<u32> {
        Ok(self.en.u32(self.bytes(at, 4)?))
    }
    fn ru64(&self, at: usize) -> AResult<u64> {
        Ok(self.en.u64(self.bytes(at, 8)?))
    }
    /// Translate a virtual address to a slice-relative file offset.
    fn vm_off(&self, addr: u64) -> Option<usize> {
        let candidates = [
            addr,
            addr & 0x0000_ffff_ffff_ffff,
            addr & 0x0000_7fff_ffff_ffff,
        ];
        for a in candidates {
            for &(vmaddr, fileoff, filesize) in &self.segments {
                if a >= vmaddr && a - vmaddr < filesize {
                    return usize::try_from(fileoff + (a - vmaddr)).ok();
                }
            }
        }
        None
    }
    fn ptr_at_vm(&self, addr: u64) -> AResult<u64> {
        let off = self
            .vm_off(addr)
            .ok_or_else(|| format!("address {addr:#x} not in any segment"))?;
        self.ru64(off)
    }
    fn cstr_at_vm(&self, addr: u64) -> AResult<String> {
        let off = self
            .vm_off(addr)
            .ok_or_else(|| format!("string at {addr:#x} not mapped"))?;
        let raw = self.bytes(off, self.data.len() - off.min(self.data.len()))?;
        let end = raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw.len())
            .min(4096);
        Ok(String::from_utf8_lossy(&raw[..end]).into_owned())
    }
    fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.sectname == name)
    }
    fn section_ptrs(&self, name: &str) -> Vec<u64> {
        let Some(sec) = self.section(name) else {
            return Vec::new();
        };
        let count = (sec.size / 8) as usize;
        let mut out = Vec::with_capacity(count.min(MAX_LISTED));
        for i in 0..count.min(MAX_LISTED) {
            let at = sec.offset as usize + i * 8;
            if let Ok(v) = self.ru64(at) {
                if v != 0 {
                    out.push(v);
                }
            }
        }
        out
    }
}

fn fixed_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn cpu_name(cpu: u32) -> String {
    match cpu {
        7 => "x86".into(),
        0x0100_0007 => "x86_64".into(),
        12 => "arm".into(),
        0x0100_000c => "arm64".into(),
        0x0200_000c => "arm64_32".into(),
        18 => "ppc".into(),
        0x0100_0012 => "ppc64".into(),
        other => format!("cpu-{other}"),
    }
}

fn parse_slice(data: &[u8], base: usize, size: usize) -> AResult<Slice<'_>> {
    let raw = data
        .get(base..base.checked_add(size).ok_or("slice overflow")?)
        .ok_or("fat slice lies past end of file")?;
    if raw.len() < 4 {
        return Err("Mach-O slice too short".into());
    }
    let (en, is64, header_size) = match &raw[0..4] {
        [0xcf, 0xfa, 0xed, 0xfe] => (Endian::Little, true, 32usize),
        [0xfe, 0xed, 0xfa, 0xcf] => (Endian::Big, true, 32usize),
        [0xce, 0xfa, 0xed, 0xfe] => (Endian::Little, false, 28usize),
        [0xfe, 0xed, 0xfa, 0xce] => (Endian::Big, false, 28usize),
        _ => return Err("not a Mach-O slice".into()),
    };
    let get32 = |o: usize| -> AResult<u32> {
        raw.get(o..o + 4)
            .map(|b| en.u32(b))
            .ok_or_else(|| "Mach-O header truncated".to_string())
    };
    let cpu_type = get32(4)?;
    let cpu_subtype = get32(8)?;
    let filetype = get32(12)?;
    let ncmds = get32(16)? as usize;
    if ncmds > 4096 {
        return Err(format!("Mach-O declares {ncmds} load commands"));
    }
    let mut slice = Slice {
        data: raw,
        base,
        en,
        is64,
        cpu_type,
        cpu_subtype,
        filetype,
        segments: Vec::new(),
        sections: Vec::new(),
        dylibs: Vec::new(),
        uuid: None,
        code_signature: None,
        symbols: Vec::new(),
    };
    let mut symtab: Option<(u32, u32, u32, u32)> = None;
    let mut at = header_size;
    for _ in 0..ncmds {
        let cmd = get32(at)?;
        let cmdsize = get32(at + 4)? as usize;
        if cmdsize < 8 || at.checked_add(cmdsize).is_none_or(|e| e > raw.len()) {
            return Err("load command runs past end of slice".into());
        }
        let body = &raw[at..at + cmdsize];
        match cmd {
            0x19 if is64 => {
                // LC_SEGMENT_64
                let vmaddr = en.u64(&body[24..32]);
                let fileoff = en.u64(&body[40..48]);
                let filesize = en.u64(&body[48..56]);
                let nsects = en.u32(&body[64..68]) as usize;
                slice.segments.push((vmaddr, fileoff, filesize));
                for i in 0..nsects.min(4096) {
                    let so = 72 + i * 80;
                    let Some(sec) = body.get(so..so + 80) else {
                        break;
                    };
                    slice.sections.push(Section {
                        sectname: fixed_name(&sec[0..16]),
                        segname: fixed_name(&sec[16..32]),
                        addr: en.u64(&sec[32..40]),
                        size: en.u64(&sec[40..48]),
                        offset: en.u32(&sec[48..52]),
                        flags: en.u32(&sec[64..68]),
                    });
                }
            }
            0x1 if !is64 => {
                let vmaddr = u64::from(en.u32(&body[24..28]));
                let fileoff = u64::from(en.u32(&body[32..36]));
                let filesize = u64::from(en.u32(&body[36..40]));
                let nsects = en.u32(&body[48..52]) as usize;
                slice.segments.push((vmaddr, fileoff, filesize));
                for i in 0..nsects.min(4096) {
                    let so = 56 + i * 68;
                    let Some(sec) = body.get(so..so + 68) else {
                        break;
                    };
                    slice.sections.push(Section {
                        sectname: fixed_name(&sec[0..16]),
                        segname: fixed_name(&sec[16..32]),
                        addr: u64::from(en.u32(&sec[32..36])),
                        size: u64::from(en.u32(&sec[36..40])),
                        offset: en.u32(&sec[40..44]),
                        flags: en.u32(&sec[56..60]),
                    });
                }
            }
            0x1d => {
                // LC_CODE_SIGNATURE
                slice.code_signature = Some((
                    en.u32(&body[8..12]) as usize,
                    en.u32(&body[12..16]) as usize,
                ));
            }
            0x1b => {
                // LC_UUID
                slice.uuid = Some(
                    body[8..24]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>(),
                );
            }
            0x2 => {
                // LC_SYMTAB
                symtab = Some((
                    en.u32(&body[8..12]),
                    en.u32(&body[12..16]),
                    en.u32(&body[16..20]),
                    en.u32(&body[20..24]),
                ));
            }
            0xc | 0xd | 0x18 | 0x1f | 0x8000_0018 | 0x8000_001c | 0x8000_0022 => {
                // dylib load commands carry a name offset at +8.
                let name_off = en.u32(&body[8..12]) as usize;
                if name_off < cmdsize {
                    slice.dylibs.push(fixed_name(&body[name_off..]));
                }
            }
            _ => {}
        }
        at += cmdsize;
    }
    // Fail closed on truncated slices: a section that claims file
    // bytes past the end of the slice means the container was cut.
    // Zerofill sections (type 1 / 0x12) legitimately carry no data.
    for sec in &slice.sections {
        let stype = sec.flags & 0xff;
        if sec.size > 0 && stype != 1 && stype != 0x12 {
            let end = u64::from(sec.offset) + sec.size;
            if end > raw.len() as u64 {
                return Err(format!(
                    "section {} claims bytes to {end}, past the {}-byte slice (truncated?)",
                    sec.sectname,
                    raw.len()
                ));
            }
        }
    }
    if let Some((symoff, nsyms, stroff, strsize)) = symtab {
        let entry = if is64 { 16usize } else { 12usize };
        for i in 0..(nsyms as usize).min(1_000_000) {
            let at = symoff as usize + i * entry;
            let Some(rec) = raw.get(at..at + 4) else {
                break;
            };
            let strx = en.u32(rec) as usize;
            if strx == 0 || strx >= strsize as usize {
                continue;
            }
            let start = stroff as usize + strx;
            let Some(sraw) = raw.get(start..(stroff as usize + strsize as usize).min(raw.len()))
            else {
                continue;
            };
            let name = fixed_name(sraw);
            if !name.is_empty() {
                slice.symbols.push(name);
            }
        }
    }
    Ok(slice)
}

/// Split a (possibly fat) Mach-O into slices.
fn macho_slices(data: &[u8]) -> AResult<Vec<(String, usize, usize)>> {
    // Returns (arch, file offset, size) per slice.
    if data.len() >= 8 && (&data[0..4] == b"\xca\xfe\xba\xbe" || &data[0..4] == b"\xca\xfe\xba\xbf")
    {
        let fat64 = &data[0..4] == b"\xca\xfe\xba\xbf";
        let n = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
        if n == 0 || n > 64 {
            return Err(format!("fat Mach-O declares {n} architectures"));
        }
        let entry = if fat64 { 32usize } else { 20usize };
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let at = 8 + i * entry;
            let rec = data.get(at..at + entry).ok_or("fat header truncated")?;
            let cpu = u32::from_be_bytes(rec[0..4].try_into().unwrap());
            let (off, size) = if fat64 {
                (
                    u64::from_be_bytes(rec[8..16].try_into().unwrap()),
                    u64::from_be_bytes(rec[16..24].try_into().unwrap()),
                )
            } else {
                (
                    u64::from(u32::from_be_bytes(rec[8..12].try_into().unwrap())),
                    u64::from(u32::from_be_bytes(rec[12..16].try_into().unwrap())),
                )
            };
            let off = usize::try_from(off).map_err(|_| "fat slice offset overflow")?;
            let size = usize::try_from(size).map_err(|_| "fat slice size overflow")?;
            if off.checked_add(size).is_none_or(|e| e > data.len()) {
                return Err("fat slice lies past end of file".into());
            }
            out.push((cpu_name(cpu), off, size));
        }
        Ok(out)
    } else {
        Ok(vec![("single".into(), 0, data.len())])
    }
}

// --- ObjC2 metadata --------------------------------------------------------

fn method_list(slice: &Slice<'_>, addr: u64) -> AResult<Vec<Value>> {
    if addr == 0 {
        return Ok(Vec::new());
    }
    let off = slice
        .vm_off(addr)
        .ok_or_else(|| "method list not mapped".to_string())?;
    let entsize_flags = slice.ru32(off)?;
    let count = slice.ru32(off + 4)? as usize;
    if count > MAX_LISTED {
        return Err(format!("method list declares {count} methods"));
    }
    let relative = entsize_flags & 0x4000_0000 != 0;
    let entsize = (entsize_flags & 0x0000_fffc) as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let entry_addr = addr + 8 + (i * entsize) as u64;
        let eoff = slice
            .vm_off(entry_addr)
            .ok_or_else(|| "method entry not mapped".to_string())?;
        let (name, types) = if relative {
            if entsize < 12 {
                return Err("relative method entry too small".into());
            }
            let name_rel = slice.en.i32(slice.bytes(eoff, 4)?);
            let types_rel = slice.en.i32(slice.bytes(eoff + 4, 4)?);
            let name_addr = (entry_addr as i64 + i64::from(name_rel)) as u64;
            let types_addr = (entry_addr + 4) as i64 + i64::from(types_rel);
            // The name field of a relative method points at a pointer
            // to the selector string in some runtimes and directly at
            // the string in others; prefer the direct string when it
            // reads as text.
            let direct = slice.cstr_at_vm(name_addr).unwrap_or_default();
            let name =
                if direct.chars().all(|c| c.is_ascii_graphic() || c == ' ') && !direct.is_empty() {
                    direct
                } else {
                    let ptr = slice.ptr_at_vm(name_addr).unwrap_or(0);
                    slice.cstr_at_vm(ptr).unwrap_or_default()
                };
            (
                name,
                slice.cstr_at_vm(types_addr as u64).unwrap_or_default(),
            )
        } else {
            if entsize < 24 {
                return Err("method entry too small".into());
            }
            let name_ptr = slice.ru64(eoff)?;
            let types_ptr = slice.ru64(eoff + 8)?;
            (
                slice.cstr_at_vm(name_ptr).unwrap_or_default(),
                slice.cstr_at_vm(types_ptr).unwrap_or_default(),
            )
        };
        out.push(json!({"name": name, "types": types}));
    }
    Ok(out)
}

fn protocol_at(slice: &Slice<'_>, addr: u64) -> AResult<Value> {
    protocol_at_depth(slice, addr, 0)
}

fn protocol_at_depth(slice: &Slice<'_>, addr: u64, depth: usize) -> AResult<Value> {
    if depth > 8 {
        return Err("protocol inheritance chain too deep".into());
    }
    let off = slice
        .vm_off(addr)
        .ok_or_else(|| "protocol not mapped".to_string())?;
    let name_ptr = slice.ru64(off + 8)?;
    let name = slice.cstr_at_vm(name_ptr).unwrap_or_default();
    let read_methods = |field: usize| -> Vec<String> {
        let list_addr = slice.ru64(off + field).unwrap_or(0);
        method_list(slice, list_addr)
            .unwrap_or_default()
            .iter()
            .filter_map(|m| m.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect()
    };
    let mut inherited = Vec::new();
    let plist_addr = slice.ru64(off + 16).unwrap_or(0);
    if plist_addr != 0 {
        if let Some(poff) = slice.vm_off(plist_addr) {
            if let Ok(count) = slice.ru64(poff) {
                for i in 0..(count as usize).min(256) {
                    if let Ok(p) = slice.ru64(poff + 8 + i * 8) {
                        if let Ok(v) = protocol_at_depth(slice, p, depth + 1) {
                            if let Some(n) = v.get("name").and_then(Value::as_str) {
                                inherited.push(n.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(json!({
        "name": name,
        "inherits": inherited,
        "instance_methods": read_methods(24),
        "class_methods": read_methods(32),
        "optional_instance_methods": read_methods(40),
        "optional_class_methods": read_methods(48),
    }))
}

fn protocol_list(slice: &Slice<'_>, addr: u64) -> Vec<Value> {
    if addr == 0 {
        return Vec::new();
    }
    let Some(off) = slice.vm_off(addr) else {
        return Vec::new();
    };
    let Ok(count) = slice.ru64(off) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for i in 0..(count as usize).min(1024) {
        if let Ok(p) = slice.ru64(off + 8 + i * 8) {
            if let Ok(v) = protocol_at(slice, p) {
                out.push(v);
            }
        }
    }
    out
}

fn class_at(slice: &Slice<'_>, addr: u64, depth: usize) -> AResult<Value> {
    if depth > 4 {
        return Err("class chain too deep".into());
    }
    let off = slice
        .vm_off(addr)
        .ok_or_else(|| "class not mapped".to_string())?;
    let isa = slice.ru64(off)?;
    let super_ptr = slice.ru64(off + 8)?;
    let data_ptr = slice.ru64(off + 32)? & 0x0000_7fff_ffff_fff8;
    let doff = slice
        .vm_off(data_ptr)
        .ok_or_else(|| "class data not mapped".to_string())?;
    let flags = slice.ru32(doff)?;
    let instance_size = slice.ru32(doff + 8)?;
    // class_ro_t (LP64): flags, instanceStart, instanceSize, a u32
    // reserved, then pointers from offset 16: ivarLayout, name,
    // baseMethods, baseProtocols, ivars, weakIvarLayout,
    // baseProperties.
    let name_ptr = slice.ru64(doff + 24)?;
    let name = slice.cstr_at_vm(name_ptr).unwrap_or_default();
    let methods_ptr = slice.ru64(doff + 32)?;
    let protocols_ptr = slice.ru64(doff + 40)?;
    let ivars_ptr = slice.ru64(doff + 48)?;
    let props_ptr = slice.ru64(doff + 64)?;
    let superclass_name = if super_ptr != 0 {
        class_at(slice, super_ptr, depth + 1)
            .ok()
            .and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
    } else {
        None
    };
    let mut class_methods: Vec<Value> = Vec::new();
    if isa != 0 {
        if let Ok(meta) = class_at(slice, isa, depth + 1) {
            if let Some(Value::Array(a)) = meta.get("instance_methods") {
                class_methods = a.clone();
            }
        }
    }
    let ivars = ivar_list(slice, ivars_ptr);
    let properties = property_list(slice, props_ptr);
    Ok(json!({
        "name": name,
        "superclass": superclass_name,
        "is_meta": flags & 0x1 != 0,
        "instance_size": instance_size,
        "instance_methods": method_list(slice, methods_ptr).unwrap_or_default(),
        "class_methods": class_methods,
        "protocols": protocol_list(slice, protocols_ptr)
            .iter().filter_map(|p| p.get("name").and_then(Value::as_str).map(str::to_owned)).collect::<Vec<_>>(),
        "ivars": ivars,
        "properties": properties,
    }))
}

fn ivar_list(slice: &Slice<'_>, addr: u64) -> Vec<Value> {
    if addr == 0 {
        return Vec::new();
    }
    let Some(off) = slice.vm_off(addr) else {
        return Vec::new();
    };
    let (Ok(entsize), Ok(count)) = (slice.ru32(off), slice.ru32(off + 4)) else {
        return Vec::new();
    };
    let entsize = (entsize & 0x0000_fffc) as usize;
    let mut out = Vec::new();
    for i in 0..(count as usize).min(MAX_LISTED) {
        let eoff = off + 8 + i * entsize;
        let (Ok(name_ptr), Ok(type_ptr), Ok(size)) = (
            slice.ru64(eoff + 8),
            slice.ru64(eoff + 16),
            slice.ru32(eoff + 28),
        ) else {
            continue;
        };
        out.push(json!({
            "name": slice.cstr_at_vm(name_ptr).unwrap_or_default(),
            "type": slice.cstr_at_vm(type_ptr).unwrap_or_default(),
            "size": size,
        }));
    }
    out
}

fn property_list(slice: &Slice<'_>, addr: u64) -> Vec<Value> {
    if addr == 0 {
        return Vec::new();
    }
    let Some(off) = slice.vm_off(addr) else {
        return Vec::new();
    };
    let (Ok(entsize), Ok(count)) = (slice.ru32(off), slice.ru32(off + 4)) else {
        return Vec::new();
    };
    let entsize = (entsize & 0x0000_fffc) as usize;
    let mut out = Vec::new();
    for i in 0..(count as usize).min(MAX_LISTED) {
        let eoff = off + 8 + i * entsize;
        let (Ok(name_ptr), Ok(attrs_ptr)) = (slice.ru64(eoff), slice.ru64(eoff + 8)) else {
            continue;
        };
        out.push(json!({
            "name": slice.cstr_at_vm(name_ptr).unwrap_or_default(),
            "attributes": slice.cstr_at_vm(attrs_ptr).unwrap_or_default(),
        }));
    }
    out
}

fn objc_census(slice: &Slice<'_>) -> Value {
    if !slice.is64 {
        return json!({"classes": [], "protocols": [], "note": "ObjC walk is 64-bit only"});
    }
    let classes: Vec<Value> = slice
        .section_ptrs("__objc_classlist")
        .iter()
        .filter_map(|&p| class_at(slice, p, 0).ok())
        .collect();
    let protocols: Vec<Value> = slice
        .section_ptrs("__objc_protolist")
        .iter()
        .filter_map(|&p| protocol_at(slice, p).ok())
        .collect();
    let categories = slice.section_ptrs("__objc_catlist").len();
    json!({
        "classes": classes,
        "protocols": protocols,
        "category_count": categories,
    })
}

// --- Swift 5 metadata ------------------------------------------------------

fn swift_kind_name(kind: u32) -> String {
    match kind {
        0 => "module".into(),
        1 => "extension".into(),
        2 => "anonymous".into(),
        3 => "protocol".into(),
        4 => "opaque_type".into(),
        16 => "class".into(),
        17 => "struct".into(),
        18 => "enum".into(),
        19 => "type_alias".into(),
        other => format!("kind-{other}"),
    }
}

fn swift_census(slice: &Slice<'_>) -> Value {
    let mut types = Vec::new();
    if let Some(sec) = slice.section("__swift5_types") {
        let count = (sec.size / 4) as usize;
        for i in 0..count.min(MAX_LISTED) {
            let at = sec.offset as usize + i * 4;
            let Ok(raw) = slice.bytes(at, 4) else {
                continue;
            };
            let rel = slice.en.i32(raw);
            let entry_vm = sec.addr + (i * 4) as u64;
            let target = (entry_vm as i64 + i64::from(rel)) as u64;
            let Some(toff) = slice.vm_off(target) else {
                continue;
            };
            let (Ok(flags), Ok(name_raw)) = (slice.ru32(toff), slice.bytes(toff + 8, 4)) else {
                continue;
            };
            let name_rel = slice.en.i32(name_raw);
            let name_addr = (target + 8) as i64 + i64::from(name_rel);
            let name = slice.cstr_at_vm(name_addr as u64).unwrap_or_default();
            types.push(json!({"name": name, "kind": swift_kind_name(flags & 0x1f)}));
        }
    }
    let mut protocols = Vec::new();
    if let Some(sec) = slice.section("__swift5_proto") {
        let count = (sec.size / 4) as usize;
        for i in 0..count.min(MAX_LISTED) {
            let at = sec.offset as usize + i * 4;
            let Ok(raw) = slice.bytes(at, 4) else {
                continue;
            };
            let rel = slice.en.i32(raw);
            let entry_vm = sec.addr + (i * 4) as u64;
            let target = (entry_vm as i64 + i64::from(rel)) as u64;
            let Some(toff) = slice.vm_off(target) else {
                continue;
            };
            let Ok(name_raw) = slice.bytes(toff + 8, 4) else {
                continue;
            };
            let name_rel = slice.en.i32(name_raw);
            let name_addr = (target + 8) as i64 + i64::from(name_rel);
            if let Ok(name) = slice.cstr_at_vm(name_addr as u64) {
                protocols.push(name);
            }
        }
    }
    let mut demangled = Vec::new();
    for sym in &slice.symbols {
        let trimmed = sym.strip_prefix('_').unwrap_or(sym);
        if trimmed.starts_with("$s") || trimmed.starts_with("$S") || trimmed.starts_with("$e") {
            let d = crate::swift_demangle::demangle(sym);
            if d.status == crate::swift_demangle::Status::Demangled {
                demangled.push(json!({"mangled": sym, "demangled": d.demangled}));
            }
        }
    }
    json!({
        "types": types,
        "protocols": protocols,
        "demangled_symbols": demangled,
    })
}

// --- Code signature --------------------------------------------------------

fn code_signature_census(slice: &Slice<'_>) -> AResult<Value> {
    let Some((off, size)) = slice.code_signature else {
        return Ok(json!({"present": false}));
    };
    let blob = slice.bytes(off, size)?;
    if blob.len() < 12 {
        return Err("code signature blob truncated".into());
    }
    let be32 = |b: &[u8]| u32::from_be_bytes(b.try_into().unwrap());
    let magic = be32(&blob[0..4]);
    if magic != 0xfade_0cc0 {
        return Err(format!(
            "code signature superblob magic is {magic:#x}, not 0xfade0cc0"
        ));
    }
    let total = be32(&blob[4..8]) as usize;
    let count = be32(&blob[8..12]) as usize;
    if count > 64 || total > blob.len() {
        return Err("code signature superblob header is inconsistent".into());
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let at = 12 + i * 8;
        let slot = be32(&blob[at..at + 4]);
        let eoff = be32(&blob[at + 4..at + 8]) as usize;
        let entry = blob
            .get(eoff..)
            .ok_or("signature entry lies past the blob")?;
        if entry.len() < 8 {
            return Err("signature entry truncated".into());
        }
        let emagic = be32(&entry[0..4]);
        let elen = be32(&entry[4..8]) as usize;
        let mut row = json!({
            "slot": slot,
            "slot_name": sig_slot_name(slot),
            "magic": format!("{emagic:#010x}"),
            "length": elen,
        });
        if emagic == 0xfade_0b02 && elen >= 48 && entry.len() >= 48 {
            // CodeDirectory: ident string at the ident offset.
            let ident_off = be32(&entry[20..24]) as usize;
            if let Some(s) = entry.get(ident_off..) {
                row["code_directory"] = json!({
                    "version": format!("{:#x}", be32(&entry[8..12])),
                    "flags": format!("{:#x}", be32(&entry[12..16])),
                    "identifier": fixed_name(s),
                    "special_slots": be32(&entry[24..28]),
                    "code_slots": be32(&entry[28..32]),
                    "hash_type": entry[37],
                    "page_size_log2": entry[39],
                });
            }
        }
        if (slot == 5 || slot == 7) && elen >= 8 {
            let payload = &entry[8..elen.min(entry.len())];
            if let Ok(v) = parse_plist(payload) {
                row["entitlements"] = v.to_json();
            }
        }
        entries.push(row);
    }
    Ok(json!({"present": true, "total_length": total, "entries": entries}))
}

fn sig_slot_name(slot: u32) -> &'static str {
    match slot {
        0 => "code_directory",
        1 => "info",
        2 => "requirements",
        3 => "resource_directory",
        4 => "application_specific",
        5 => "entitlements",
        6 => "rep_entitlements",
        7 => "der_entitlements",
        0x1000 => "code_directory_sha256",
        0x1001 => "code_directory_sha256_only",
        0x1002 => "code_directory_sha384",
        0x10000 => "cms_signature",
        _ => "other",
    }
}

fn macho_census(data: &[u8]) -> AResult<Value> {
    let slices = macho_slices(data)?;
    let mut out = Vec::with_capacity(slices.len());
    for (arch, off, size) in &slices {
        let slice = parse_slice(data, *off, *size)?;
        let sections: Vec<Value> = slice
            .sections
            .iter()
            .map(|s| {
                json!({
                    "segment": s.segname,
                    "name": s.sectname,
                    "address": format!("{:#x}", s.addr),
                    "size": s.size,
                })
            })
            .collect();
        out.push(json!({
            "arch": arch,
            "file_offset": off,
            "size": size,
            "cpu": cpu_name(slice.cpu_type),
            "filetype": slice.filetype,
            "uuid": slice.uuid,
            "dylibs": slice.dylibs,
            "sections": sections,
            "objc": objc_census(&slice),
            "swift": swift_census(&slice),
            "code_signature": code_signature_census(&slice)?,
        }));
    }
    Ok(json!({"slice_count": out.len(), "slices": out}))
}

// ---------------------------------------------------------------------------
// Compiled asset catalogs (.car): the BOM store (block index, named
// variables, B-trees) and the catalog records inside it. Pixel data
// is not decoded.

struct Bom<'a> {
    data: &'a [u8],
    version: u32,
    blocks: Vec<(u32, u32)>,
    vars: Vec<(String, u32)>,
}

fn bom_u32be(data: &[u8], at: usize) -> AResult<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
        .ok_or_else(|| "BOM read truncated".to_string())
}

fn parse_bom(data: &[u8]) -> AResult<Bom<'_>> {
    if !data.starts_with(b"BOMStore") {
        return Err("no BOMStore header (not a compiled asset catalog)".into());
    }
    let version = bom_u32be(data, 8)?;
    let directory = |field: usize, label: &str| -> AResult<&[u8]> {
        let off = bom_u32be(data, field)? as usize;
        let len = bom_u32be(data, field + 4)? as usize;
        data.get(off..off.checked_add(len).ok_or("BOM directory overflow")?)
            .ok_or_else(|| format!("BOM {label} lies past end of file"))
    };
    let index = directory(16, "block index")?;
    let vars_table = directory(24, "variables")?;
    let n = bom_u32be(index, 0)? as usize;
    if n > 4_000_000 || n > index.len().saturating_sub(4) / 8 {
        return Err(format!("BOM declares {n} blocks"));
    }
    let mut blocks = Vec::with_capacity(n);
    for i in 0..n {
        blocks.push((bom_u32be(index, 4 + i * 8)?, bom_u32be(index, 8 + i * 8)?));
    }
    let nv = bom_u32be(vars_table, 0)? as usize;
    if nv > 4096 {
        return Err(format!("BOM declares {nv} variables"));
    }
    let mut vars = Vec::with_capacity(nv);
    let mut p = 4usize;
    for _ in 0..nv {
        let idx = bom_u32be(vars_table, p)?;
        let len = usize::from(*vars_table.get(p + 4).ok_or("BOM variable truncated")?);
        let name = vars_table
            .get(p + 5..p + 5 + len)
            .ok_or("BOM variable name truncated")?;
        vars.push((String::from_utf8_lossy(name).into_owned(), idx));
        p += 5 + len;
    }
    Ok(Bom {
        data,
        version,
        blocks,
        vars,
    })
}

impl<'a> Bom<'a> {
    fn block(&self, id: u32) -> Option<&'a [u8]> {
        let &(addr, len) = self.blocks.get(id as usize)?;
        self.data.get(addr as usize..addr as usize + len as usize)
    }
    fn var(&self, name: &str) -> Option<&'a [u8]> {
        let id = self.vars.iter().find(|(n, _)| n == name)?.1;
        self.block(id)
    }
    /// (key, value) entries of a BOM B-tree variable, in order.
    fn tree_entries(&self, name: &str) -> AResult<Vec<(&'a [u8], &'a [u8])>> {
        let mut out = Vec::new();
        let Some((_, id)) = self.vars.iter().find(|(n, _)| n == name) else {
            return Ok(out);
        };
        let tree = self
            .block(*id)
            .ok_or_else(|| format!("{name}: tree block missing"))?;
        if tree.get(..4) != Some(b"tree") {
            return Err(format!("{name} is not a BOM tree"));
        }
        let mut node_id = bom_u32be(tree, 8)?;
        if node_id == 0 {
            return Ok(out);
        }
        // Descend to the leftmost leaf.
        let mut guard = 0usize;
        loop {
            guard += 1;
            if guard > 1_000_000 {
                return Err(format!("{name}: tree descent does not terminate"));
            }
            let node = self
                .block(node_id)
                .ok_or_else(|| format!("{name}: missing node {node_id}"))?;
            if node.len() < 12 {
                return Err(format!("{name}: node {node_id} truncated"));
            }
            let leaf = u16::from_be_bytes(node[0..2].try_into().unwrap()) != 0;
            if leaf {
                break;
            }
            let count = usize::from(u16::from_be_bytes(node[2..4].try_into().unwrap()));
            if count == 0 {
                return Ok(out);
            }
            node_id = bom_u32be(node, 12)?;
            if node_id == 0 {
                return Err(format!("{name}: internal node has no child"));
            }
        }
        // Walk leaves through forward links.
        let mut leaves = 0usize;
        while node_id != 0 {
            leaves += 1;
            if leaves > 1_000_000 {
                return Err(format!("{name}: leaf chain does not terminate"));
            }
            let node = self
                .block(node_id)
                .ok_or_else(|| format!("{name}: missing leaf {node_id}"))?;
            if node.len() < 12 {
                return Err(format!("{name}: leaf {node_id} truncated"));
            }
            let leaf = u16::from_be_bytes(node[0..2].try_into().unwrap()) != 0;
            if !leaf {
                return Err(format!("{name}: forward link reaches a non-leaf"));
            }
            let count = usize::from(u16::from_be_bytes(node[2..4].try_into().unwrap()));
            let next = bom_u32be(node, 4)?;
            for i in 0..count {
                let v = bom_u32be(node, 12 + i * 8)?;
                let k = bom_u32be(node, 16 + i * 8)?;
                let kb = self
                    .block(k)
                    .ok_or_else(|| format!("{name}: entry key block missing"))?;
                let vb = self
                    .block(v)
                    .ok_or_else(|| format!("{name}: entry value block missing"))?;
                out.push((kb, vb));
                if out.len() > 1_000_000 {
                    return Err(format!("{name}: too many tree entries"));
                }
            }
            node_id = next;
        }
        Ok(out)
    }
}

fn car_attribute_name(id: u32) -> String {
    match id {
        0 => "look",
        1 => "element",
        2 => "part",
        3 => "size",
        4 => "direction",
        5 => "placeholder",
        6 => "value",
        7 => "appearance",
        8 => "dimension1",
        9 => "dimension2",
        10 => "state",
        11 => "layer",
        12 => "scale",
        13 => "localization",
        14 => "presentation-state",
        15 => "idiom",
        16 => "subtype",
        17 => "identifier",
        18 => "previous-value",
        19 => "previous-state",
        20 => "horizontal-size-class",
        21 => "vertical-size-class",
        22 => "memory-level-class",
        23 => "graphics-feature-set-class",
        24 => "display-gamut",
        25 => "deployment-target",
        26 => "glyph-weight",
        27 => "glyph-size",
        other => return format!("attribute-{other}"),
    }
    .into()
}

fn car_fixed_str(b: &[u8]) -> String {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|x| u32::from_le_bytes(x.try_into().unwrap()))
}
fn le_u16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2)
        .map(|x| u16::from_le_bytes(x.try_into().unwrap()))
}

pub fn car_census(data: &[u8]) -> AResult<Value> {
    let bom = parse_bom(data)?;
    let header = bom.var("CARHEADER").and_then(|b| {
        Some(json!({
            "coreui_version": le_u32(b, 4)?,
            "storage_version": le_u32(b, 8)?,
            "storage_timestamp": le_u32(b, 12)?,
            "rendition_count": le_u32(b, 16)?,
            "main_version": car_fixed_str(b.get(20..148)?),
            "version": car_fixed_str(b.get(148..404)?),
            "uuid": b.get(404..420)?.iter().map(|x| format!("{x:02X}")).collect::<String>(),
            "associated_checksum": le_u32(b, 420)?,
            "schema_version": le_u32(b, 424)?,
            "color_space_id": le_u32(b, 428)?,
            "key_semantics": le_u32(b, 432)?,
        }))
    });
    let mut key_ids: Vec<u32> = bom
        .var("KEYFORMAT")
        .map(|b| {
            let n = le_u32(b, 8).unwrap_or(0) as usize;
            (0..n.min(64))
                .filter_map(|i| le_u32(b, 12 + i * 4))
                .collect()
        })
        .unwrap_or_default();
    if let Some(b) = bom.var("KEYFORMATWORKAROUND") {
        for (i, id) in key_ids.iter_mut().enumerate() {
            if let Some(w) = le_u32(b, i * 4) {
                if w != 0 {
                    *id = w;
                }
            }
        }
    }
    let key_format: Vec<String> = key_ids.iter().map(|&i| car_attribute_name(i)).collect();
    let mut facets = Vec::new();
    let mut ident_to_facet: BTreeMap<u16, String> = BTreeMap::new();
    for (k, v) in bom.tree_entries("FACETKEYS")? {
        let name = String::from_utf8_lossy(k)
            .trim_end_matches('\0')
            .to_string();
        let n = usize::from(le_u16(v, 4).unwrap_or(0));
        let mut attributes = serde_json::Map::new();
        for i in 0..n.min(64) {
            let (Some(a), Some(val)) = (le_u16(v, 6 + i * 4), le_u16(v, 8 + i * 4)) else {
                break;
            };
            if a == 17 {
                ident_to_facet.insert(val, name.clone());
            }
            attributes.insert(car_attribute_name(u32::from(a)), json!(val));
        }
        facets.push(json!({"name": name, "attributes": attributes}));
    }
    let appearances: Vec<Value> = bom
        .tree_entries("APPEARANCEKEYS")?
        .iter()
        .map(|(k, v)| {
            json!({
                "name": String::from_utf8_lossy(k).trim_end_matches('\0').to_string(),
                "value": le_u32(v, 0).unwrap_or(0),
            })
        })
        .collect();
    let ident_pos = key_ids.iter().position(|&i| i == 17);
    let mut renditions = Vec::new();
    for (k, v) in bom.tree_entries("RENDITIONS")? {
        let mut key = serde_json::Map::new();
        for (i, id) in key_ids.iter().enumerate() {
            if let Some(val) = le_u16(k, i * 2) {
                if val != 0 {
                    key.insert(car_attribute_name(*id), json!(val));
                }
            }
        }
        let facet = ident_pos
            .and_then(|p| le_u16(k, p * 2))
            .and_then(|id| ident_to_facet.get(&id).cloned());
        let csi = v.get(..4) == Some(b"ISTC");
        let mut row = json!({
            "key": key,
            "facet": facet,
            "csi": csi,
            "value_bytes": v.len(),
        });
        if csi {
            row["name"] = json!(v.get(40..168).map(car_fixed_str));
            row["width"] = json!(le_u32(v, 12));
            row["height"] = json!(le_u32(v, 16));
            row["scale"] = json!(le_u32(v, 20).map(|s| f64::from(s) / 100.0));
            row["pixel_format"] = json!(le_u32(v, 24).map(|f| {
                f.to_be_bytes()
                    .iter()
                    .map(|&b| {
                        if b.is_ascii_graphic() || b == b' ' {
                            char::from(b)
                        } else {
                            '?'
                        }
                    })
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            }));
            row["layout"] = json!(le_u16(v, 36));
            row["payload_bytes"] = json!(le_u32(v, 180));
        }
        renditions.push(row);
    }
    Ok(json!({
        "bom_version": bom.version,
        "block_count": bom.blocks.len(),
        "variables": bom.vars.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
        "header": header,
        "key_format": key_format,
        "facets": facets,
        "appearances": appearances,
        "renditions": renditions,
    }))
}

// ---------------------------------------------------------------------------
// Tool handler: census_apple_target

fn census_bytes(bytes: &[u8], name_hint: &str) -> Value {
    let mut findings = serde_json::Map::new();
    let mut errors = serde_json::Map::new();
    let lower = name_hint.to_ascii_lowercase();
    let is_macho = bytes.starts_with(b"\xcf\xfa\xed\xfe")
        || bytes.starts_with(b"\xfe\xed\xfa\xcf")
        || bytes.starts_with(b"\xce\xfa\xed\xfe")
        || bytes.starts_with(b"\xfe\xed\xfa\xce")
        || bytes.starts_with(b"\xca\xfe\xba\xbe")
        || bytes.starts_with(b"\xca\xfe\xba\xbf");
    let mut kind = "unknown";
    if is_macho {
        kind = "mach-o";
        match macho_census(bytes) {
            Ok(v) => {
                findings.insert("mach_o".into(), v);
            }
            Err(e) => {
                errors.insert("mach_o".into(), json!(e));
            }
        }
    } else if bytes.starts_with(b"BOMStore") || lower.ends_with(".car") {
        kind = "asset-catalog";
        match car_census(bytes) {
            Ok(v) => {
                findings.insert("asset_catalog".into(), v);
            }
            Err(e) => {
                errors.insert("asset_catalog".into(), json!(e));
            }
        }
    } else if bytes.starts_with(b"NIBArchive") || lower.ends_with(".nib") {
        kind = "nib";
        match parse_nib(bytes) {
            Ok(v) => {
                findings.insert("nib".into(), v);
            }
            Err(e) => {
                errors.insert("nib".into(), json!(e));
            }
        }
    } else if bytes.starts_with(b"bplist") || lower.ends_with(".plist") {
        match parse_plist(bytes) {
            Ok(v) => match keyed_archive_from_plist(&v) {
                Ok(archive) => {
                    kind = "keyed-archive";
                    findings.insert(
                        "keyed_archive".into(),
                        json!({
                            "archiver": archive.archiver,
                            "version": archive.version.map(|i| i.to_string()),
                            "top": archive.top.iter().map(|(k, u)| json!({"key": k, "object": u})).collect::<Vec<_>>(),
                            "object_count": archive.objects.len(),
                            "objects": archive.object_rows(),
                            "projection": archive.projection(),
                        }),
                    );
                }
                Err(_) => {
                    kind = "plist";
                    findings.insert("plist".into(), v.to_json());
                }
            },
            Err(e) => {
                kind = "plist";
                errors.insert("plist".into(), json!(e));
            }
        }
    }
    // A keyed-archive nib carries a bplist header; when the caller
    // names it .nib the nib projection above already ran. A .nib that
    // arrived as a plain bplist is re-read as a nib when it decodes
    // as a keyed archive with nib-style top keys.
    json!({
        "kind": kind,
        "size": bytes.len(),
        "findings": findings,
        "errors": errors,
        "ok": errors.is_empty(),
    })
}

pub fn census_apple_target(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file(&path)?;
    let bytes = std::fs::read(&path).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read target: {e}"),
        )
    })?;
    let hint = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let census = census_bytes(&bytes, &hint);
    let ok = census.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let mut evidence = Evidence::new("census_apple_target", "apple");
    evidence.subject = Some(subject);
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.coverage.exhaustive = ok;
    let mut finding = Finding::new("apple_census", Confidence::Observed, census);
    if !ok {
        finding = finding.with_limitation(
            "The target did not decode cleanly; the errors map names the failing surface and no structure was inferred past the failure.",
        );
        evidence.add_unknown(
            "apple_census",
            "target failed closed during Apple census decoding",
        );
    }
    evidence.add_finding(finding);
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bplist_round_trip_via_python_fixture_shape() {
        // Hand-built minimal bplist00: dict {"a": 1}. Objects:
        // 0: dict(1) keys=[1] vals=[2]; 1: "a"; 2: int 1.
        let mut data = b"bplist00".to_vec();
        let obj0 = data.len();
        data.extend_from_slice(&[0xd1, 0x01, 0x02]);
        let obj1 = data.len();
        data.extend_from_slice(&[0x51, b'a']);
        let obj2 = data.len();
        data.extend_from_slice(&[0x10, 0x01]);
        let oto = data.len();
        for o in [obj0, obj1, obj2] {
            data.push(o as u8);
        }
        let mut trailer = [0u8; 32];
        trailer[6] = 1;
        trailer[7] = 1;
        trailer[8..16].copy_from_slice(&3u64.to_be_bytes());
        trailer[16..24].copy_from_slice(&0u64.to_be_bytes());
        trailer[24..32].copy_from_slice(&(oto as u64).to_be_bytes());
        data.extend_from_slice(&trailer);
        let v = parse_plist(&data).unwrap();
        assert_eq!(v.get("a"), Some(&PVal::Int(1)));
    }

    #[test]
    fn truncated_bplist_fails_closed() {
        let mut data = b"bplist00".to_vec();
        data.extend_from_slice(&[0xd1, 0x01]);
        assert!(parse_plist(&data).is_err());
        let junk = b"bplist00garbagegarbagegarbagegarbage!!";
        assert!(parse_plist(junk).is_err());
    }

    #[test]
    fn xml_plist_nested_dict() {
        let xml = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>outer</key><dict><key>n</key><integer>7</integer></dict><key>s</key><string>x</string></dict></plist>";
        let v = parse_plist(xml.as_bytes()).unwrap();
        assert_eq!(v.get("s").and_then(PVal::as_str), Some("x"));
        let outer = v.get("outer").unwrap();
        assert_eq!(outer.get("n"), Some(&PVal::Int(7)));
    }

    #[test]
    fn keyed_archive_projection_expands_once() {
        let xml = "<plist version=\"1.0\"><dict><key>$archiver</key><string>NSKeyedArchiver</string><key>$version</key><integer>100000</integer><key>$top</key><dict><key>root</key><dict><key>CF$UID</key><integer>1</integer></dict></dict><key>$objects</key><array><string>$null</string><dict><key>$class</key><dict><key>CF$UID</key><integer>2</integer></dict><key>name</key><dict><key>CF$UID</key><integer>3</integer></dict></dict><dict><key>$classname</key><string>Planted</string></dict><string>widget</string></array></dict></plist>";
        let v = parse_plist(xml.as_bytes()).unwrap();
        let a = keyed_archive_from_plist(&v).unwrap();
        let proj = a.projection();
        assert_eq!(proj["root"]["name"], json!("widget"));
        assert_eq!(proj["root"]["$class"], json!("Planted"));
        assert_eq!(a.class_name(1), Some("Planted"));
    }

    #[test]
    fn dangling_uid_fails_closed() {
        let xml = "<plist version=\"1.0\"><dict><key>$top</key><dict><key>root</key><dict><key>CF$UID</key><integer>9</integer></dict></dict><key>$objects</key><array><string>$null</string></array></dict></plist>";
        let v = parse_plist(xml.as_bytes()).unwrap();
        assert!(keyed_archive_from_plist(&v).is_err());
    }

    #[test]
    fn fat_header_slices() {
        let mut data = Vec::new();
        data.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&0x0100_000cu32.to_be_bytes()); // arm64
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&28u32.to_be_bytes());
        data.extend_from_slice(&16u32.to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        data.extend_from_slice(&[0u8; 12]);
        let slices = macho_slices(&data).unwrap();
        assert_eq!(slices.len(), 1);
        assert_eq!(slices[0].0, "arm64");
    }

    #[test]
    fn census_bytes_rejects_garbage() {
        let out = census_bytes(b"not an apple file at all", "thing.plist");
        assert_eq!(out["ok"], json!(false));
    }
}
