//! DMX (Valve Datamodel eXchange) census reader.
//!
//! Owner commission 2026-11-30 (ingest plan Decision 5, the
//! DMX deferral overruled): a census-first reader for Valve's
//! datamodel container, built clean-room from the published
//! format specification (the source2.wiki DMX page, which was
//! verified by its authors against real CS2 `.vmap` files and
//! the Source 1 datamodel code). No Valve code and no Crowbar
//! code was read for this implementation; Datamodel.NET (MIT,
//! ValveResourceFormat) serves as the differential oracle in
//! the gate harness only.
//!
//! DMX carries what the estate's Source pipeline otherwise
//! loses: a model source's flex system is stored as a
//! *combination operator* — named input controls (with stereo
//! and eyelid flags and wrinkle scales), domination rules
//! (dominators / targets), and per-state vertex delta data
//! whose `corrected` flag marks corrective shapes as stored
//! geometry. The SMD/VTA route expresses the same system as
//! QC flex-rule expressions, which Crowbar itself flags as
//! approximations ("WARNING: Expression is an approximation
//! of what can only be done via DMX file", extraction A-16).
//! This census counts and names that carriage so the loss is
//! data, not folklore.
//!
//! Container layout (both encodings share one header line,
//! `<!-- dmx encoding <enc> <ver> format <fmt> <fver> -->`):
//!
//! - `keyvalues2` (text): a token stream of quoted strings
//!   and `{ } [ ] ,`. An element is a `"<type>" { ... }`
//!   block whose first pseudo-attribute is `"id" "elementid"
//!   "<guid>"`; the element's name rides as a `"name"
//!   "string"` attribute. An element attribute referenced
//!   once is inlined as a block under the child's class name;
//!   referenced more than once it is written `"element"
//!   "<guid>"` and the element stands as its own top-level
//!   block. A reference to a GUID the file does not define
//!   is an external (stub) reference.
//! - `binary`: the header line is NUL-terminated, then
//!   (version 9 only) prefix elements, then the string table
//!   (count is i16 in versions 2-3, i32 from version 4),
//!   then the element index (type / name string refs + a
//!   16-byte GUID per element; names are inline strings in
//!   versions 1-3, string refs from version 4), then each
//!   element's attribute body in index order. Attribute
//!   values are typed by a one-byte id (1 element, 2 int,
//!   3 float, 4 bool, 5 string, 6 binary, 7 time — objectid
//!   in versions 1-2, 8 color, 9 vector2, 10 vector3,
//!   11 vector4, 12 qangle, 13 quaternion, 14 matrix,
//!   15 uint64 and 16 uint8 in version 9 only). Array ids
//!   are base+14 in versions 1-5 and base+32 in version 9.
//!   String refs are i16 in versions 2-4 and i32 in 5 and 9;
//!   strings inside arrays are always inline. An element
//!   value is an i32 index (-1 null, -2 external, followed
//!   by the target GUID as inline text).
//!
//! The census is pattern-based below the generic layer: the
//! element/attribute census is exact for any DMX file, and
//! the model / animation / session sections recognise the
//! Source 1 model and clip vocabulary (`DmeModel`,
//! `DmeJoint`, `DmeCombinationOperator`,
//! `DmeVertexDeltaData`, `DmeChannelsClip`, `DmeChannel`,
//! the `Dme*Log` family) as verified against real files in
//! the Datamodel.NET test corpus (a TF2 Heavy model source
//! and skeletal animation clips). Sections whose trigger
//! types are absent are omitted, never fabricated.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::DMX_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};
use sha2::Digest;

type Result<T> = std::result::Result<T, FathomError>;

/// Cap on names listed in any one census section; counts are
/// always exact even when the name list is capped.
const NAME_LIST_CAP: usize = 1024;
/// Sanity bound on one array's element count, checked
/// against the bytes remaining in the file before reading.
const ARRAY_COUNT_MAX: i32 = 268_435_456;

/// The fixed DMX attribute value kinds (binary ids 1-16).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AttrKind {
    Element,
    Int,
    Float,
    Bool,
    Str,
    Binary,
    Time,
    Color,
    Vector2,
    Vector3,
    Vector4,
    QAngle,
    Quaternion,
    Matrix,
    UInt64,
    UInt8,
}

impl AttrKind {
    fn name(self) -> &'static str {
        match self {
            AttrKind::Element => "element",
            AttrKind::Int => "int",
            AttrKind::Float => "float",
            AttrKind::Bool => "bool",
            AttrKind::Str => "string",
            AttrKind::Binary => "binary",
            AttrKind::Time => "time",
            AttrKind::Color => "color",
            AttrKind::Vector2 => "vector2",
            AttrKind::Vector3 => "vector3",
            AttrKind::Vector4 => "vector4",
            AttrKind::QAngle => "qangle",
            AttrKind::Quaternion => "quaternion",
            AttrKind::Matrix => "matrix",
            AttrKind::UInt64 => "uint64",
            AttrKind::UInt8 => "uint8",
        }
    }

    /// Map a scalar binary type id to its kind. Id 7 is
    /// `time` from binary version 3 on; in versions 1-2 it
    /// was `objectid`, which the format's own readers drop —
    /// the census refuses it by name rather than guess.
    fn from_binary_id(id: u8, version: u32) -> Result<AttrKind> {
        let kind = match id {
            1 => AttrKind::Element,
            2 => AttrKind::Int,
            3 => AttrKind::Float,
            4 => AttrKind::Bool,
            5 => AttrKind::Str,
            6 => AttrKind::Binary,
            7 => {
                if version <= 2 {
                    return Err(unsupported(format!(
                        "attribute type id 7 is objectid in binary {version}; \
                         objectid attributes are dropped by the format's own \
                         readers and are not censused"
                    )));
                }
                AttrKind::Time
            }
            8 => AttrKind::Color,
            9 => AttrKind::Vector2,
            10 => AttrKind::Vector3,
            11 => AttrKind::Vector4,
            12 => AttrKind::QAngle,
            13 => AttrKind::Quaternion,
            14 => AttrKind::Matrix,
            15 => AttrKind::UInt64,
            16 => AttrKind::UInt8,
            _ => {
                return Err(unsupported(format!(
                    "attribute type id {id} is not a DMX type in binary {version}"
                )));
            }
        };
        if matches!(kind, AttrKind::UInt64 | AttrKind::UInt8) && version != 9 {
            return Err(unsupported(format!(
                "{} attributes exist only in binary 9, not binary {version}",
                kind.name()
            )));
        }
        Ok(kind)
    }

    fn from_text_name(name: &str) -> Option<AttrKind> {
        Some(match name {
            "element" => AttrKind::Element,
            "int" => AttrKind::Int,
            "float" => AttrKind::Float,
            "bool" => AttrKind::Bool,
            "string" => AttrKind::Str,
            "binary" => AttrKind::Binary,
            "time" => AttrKind::Time,
            "color" => AttrKind::Color,
            "vector2" => AttrKind::Vector2,
            "vector3" => AttrKind::Vector3,
            "vector4" => AttrKind::Vector4,
            "qangle" => AttrKind::QAngle,
            "quaternion" => AttrKind::Quaternion,
            "matrix" => AttrKind::Matrix,
            "uint64" => AttrKind::UInt64,
            "uint8" => AttrKind::UInt8,
            _ => return None,
        })
    }
}

/// One attribute value. Element references are stored
/// resolved: the target element's GUID text, `None` for a
/// null reference. External (stub) references carry the
/// target GUID with a `stub:` prefix in census output; in
/// this internal form they are the `Stub` variant.
#[derive(Clone, Debug, PartialEq)]
enum AttrValue {
    Null,
    Ref(String),
    Stub(String),
    Int(i32),
    Float(f32),
    Bool(bool),
    Str(String),
    Binary(Vec<u8>),
    /// Time in the datamodel's unit: 1/10000 second.
    Time(i64),
    Color([u8; 4]),
    Vec2([f32; 2]),
    Vec3([f32; 3]),
    Vec4([f32; 4]),
    QAngle([f32; 3]),
    Quat([f32; 4]),
    Matrix([f32; 16]),
    UInt64(u64),
    UInt8(u8),
    Array(Vec<AttrValue>),
}

#[derive(Clone, Debug)]
struct Attr {
    name: String,
    kind: AttrKind,
    array: bool,
    value: AttrValue,
}

#[derive(Clone, Debug)]
struct Element {
    ty: String,
    name: String,
    /// GUID text, lowercase hyphenated (.NET Guid layout).
    id: String,
    attrs: Vec<Attr>,
}

impl Element {
    fn attr(&self, name: &str) -> Option<&Attr> {
        self.attrs.iter().find(|attr| attr.name == name)
    }
}

#[derive(Debug)]
struct DmxFile {
    encoding: String,
    encoding_version: u32,
    format: String,
    format_version: u32,
    prefix_attrs: Option<Vec<Attr>>,
    elements: Vec<Element>,
    /// Index of the root element (binary: always 0; text:
    /// the first top-level block, whose element is registered
    /// after its inlined children).
    root: usize,
}

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message).with_target("dmx file")
}

fn truncated(message: String) -> FathomError {
    FathomError::new(ErrorCode::Truncated, message).with_target("dmx file")
}

/// Format 16 raw GUID bytes the way .NET's `Guid(byte[])`
/// lays them out (first three fields little-endian), which
/// is also how the text encoding writes them.
fn guid_text(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-\
         {:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[3],
        bytes[2],
        bytes[1],
        bytes[0],
        bytes[5],
        bytes[4],
        bytes[7],
        bytes[6],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

#[derive(Debug)]
struct Header {
    encoding: String,
    encoding_version: u32,
    format: String,
    format_version: u32,
    /// Byte offset where the encoded body begins.
    body_offset: usize,
}

fn parse_header(bytes: &[u8]) -> Result<Header> {
    let window = &bytes[..bytes.len().min(1024)];
    let newline = window
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| unsupported("no DMX header line in the first 1024 bytes".to_string()))?;
    let line = std::str::from_utf8(&window[..newline])
        .map_err(|_| unsupported("DMX header line is not UTF-8".to_string()))?;
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() != 9
        || tokens[0] != "<!--"
        || tokens[1] != "dmx"
        || tokens[2] != "encoding"
        || tokens[5] != "format"
        || tokens[8] != "-->"
    {
        return Err(unsupported(format!("malformed DMX header line: {line:?}")));
    }
    let encoding = tokens[3].to_string();
    let encoding_version: u32 = tokens[4]
        .parse()
        .map_err(|_| unsupported(format!("unparsable DMX encoding version {:?}", tokens[4])))?;
    let format_version: u32 = tokens[7]
        .parse()
        .map_err(|_| unsupported(format!("unparsable DMX format version {:?}", tokens[7])))?;
    let binary = matches!(encoding.as_str(), "binary" | "binary_seqids");
    let text = matches!(
        encoding.as_str(),
        "keyvalues2" | "keyvalues2_flat" | "keyvalues2_noids"
    );
    if !binary && !text {
        return Err(unsupported(format!(
            "unsupported DMX encoding {encoding:?}"
        )));
    }
    if binary {
        let versions: &[u32] = if encoding == "binary_seqids" {
            &[9]
        } else {
            &[1, 2, 3, 4, 5, 9]
        };
        if !versions.contains(&encoding_version) {
            return Err(unsupported(format!(
                "unsupported DMX binary encoding version {encoding_version}"
            )));
        }
        if bytes.get(newline + 1) != Some(&0) {
            return Err(unsupported(
                "binary DMX header line is not NUL-terminated".to_string(),
            ));
        }
        Ok(Header {
            encoding,
            encoding_version,
            format: tokens[6].to_string(),
            format_version,
            body_offset: newline + 2,
        })
    } else {
        if ![1, 2, 3, 4].contains(&encoding_version) {
            return Err(unsupported(format!(
                "unsupported DMX keyvalues2 encoding version {encoding_version}"
            )));
        }
        Ok(Header {
            encoding,
            encoding_version,
            format: tokens[6].to_string(),
            format_version,
            body_offset: newline + 1,
        })
    }
}

/// Byte cursor over the binary body; every read is bounded
/// and names its context on truncation.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'static str,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], context: &'static str) -> Self {
        Cursor {
            bytes,
            pos: 0,
            context,
        }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        if self.remaining() < count {
            return Err(truncated(format!(
                "DMX {} overruns the file: need {count} bytes, {} remain",
                self.context,
                self.remaining()
            )));
        }
        let slice = &self.bytes[self.pos..self.pos + count];
        self.pos += count;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn i16(&mut self) -> Result<i16> {
        Ok(i16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn f32(&mut self) -> Result<f32> {
        Ok(f32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn cstring(&mut self) -> Result<String> {
        let start = self.pos;
        let mut end = start;
        while end < self.bytes.len() && self.bytes[end] != 0 {
            end += 1;
        }
        if end >= self.bytes.len() {
            return Err(truncated(format!(
                "unterminated string in DMX {}",
                self.context
            )));
        }
        let text = std::str::from_utf8(&self.bytes[start..end])
            .map_err(|_| unsupported(format!("invalid UTF-8 string in DMX {}", self.context)))?
            .to_string();
        self.pos = end + 1;
        Ok(text)
    }

    fn string_ref(&mut self, table: &[String], wide: bool) -> Result<String> {
        let index = if wide {
            self.i32()?
        } else {
            i32::from(self.i16()?)
        };
        if index < 0 || index as usize >= table.len() {
            return Err(unsupported(format!(
                "string table index {index} out of range ({} strings) in DMX {}",
                table.len(),
                self.context
            )));
        }
        Ok(table[index as usize].clone())
    }
}

/// How string values are stored at the read site: through
/// the string table (binary 4+ bodies) or inline (binary
/// 1-3 bodies, all prefix elements, and every array).
#[derive(Clone, Copy, PartialEq)]
enum StrMode {
    Table,
    Inline,
}

/// Intermediate element-reference form used while parsing
/// the binary encoding, where references are indices into
/// the element index and are resolved to GUIDs afterwards.
#[derive(Clone, Debug)]
enum RawValue {
    Final(AttrValue),
    Index(i32),
}

#[derive(Clone, Debug)]
struct RawAttr {
    name: String,
    kind: AttrKind,
    array: bool,
    value: RawValue,
}

fn read_binary_scalar(
    cur: &mut Cursor,
    table: &[String],
    wide_refs: bool,
    mode: StrMode,
    kind: AttrKind,
    in_array: bool,
) -> Result<RawValue> {
    let value = match kind {
        AttrKind::Element => {
            let index = cur.i32()?;
            match index {
                -1 => RawValue::Final(AttrValue::Null),
                -2 => RawValue::Final(AttrValue::Stub(cur.cstring()?)),
                i if i >= 0 => RawValue::Index(i),
                other => {
                    return Err(unsupported(format!(
                        "element reference index {other} is not a valid DMX reference"
                    )));
                }
            }
        }
        AttrKind::Int => RawValue::Final(AttrValue::Int(cur.i32()?)),
        AttrKind::Float => RawValue::Final(AttrValue::Float(cur.f32()?)),
        AttrKind::Bool => RawValue::Final(AttrValue::Bool(cur.u8()? != 0)),
        AttrKind::Str => {
            let text = if mode == StrMode::Table && !in_array {
                cur.string_ref(table, wide_refs)?
            } else {
                cur.cstring()?
            };
            RawValue::Final(AttrValue::Str(text))
        }
        AttrKind::Binary => {
            let len = cur.i32()?;
            if len < 0 || len as usize > cur.remaining() {
                return Err(truncated(format!(
                    "binary attribute of {len} bytes overruns the file"
                )));
            }
            RawValue::Final(AttrValue::Binary(cur.take(len as usize)?.to_vec()))
        }
        AttrKind::Time => RawValue::Final(AttrValue::Time(i64::from(cur.i32()?))),
        AttrKind::Color => {
            let raw = cur.take(4)?;
            RawValue::Final(AttrValue::Color([raw[0], raw[1], raw[2], raw[3]]))
        }
        AttrKind::Vector2 => RawValue::Final(AttrValue::Vec2([cur.f32()?, cur.f32()?])),
        AttrKind::Vector3 => RawValue::Final(AttrValue::Vec3([cur.f32()?, cur.f32()?, cur.f32()?])),
        AttrKind::Vector4 => RawValue::Final(AttrValue::Vec4([
            cur.f32()?,
            cur.f32()?,
            cur.f32()?,
            cur.f32()?,
        ])),
        AttrKind::QAngle => {
            RawValue::Final(AttrValue::QAngle([cur.f32()?, cur.f32()?, cur.f32()?]))
        }
        AttrKind::Quaternion => RawValue::Final(AttrValue::Quat([
            cur.f32()?,
            cur.f32()?,
            cur.f32()?,
            cur.f32()?,
        ])),
        AttrKind::Matrix => {
            let mut matrix = [0.0f32; 16];
            for cell in &mut matrix {
                *cell = cur.f32()?;
            }
            RawValue::Final(AttrValue::Matrix(matrix))
        }
        AttrKind::UInt64 => RawValue::Final(AttrValue::UInt64(cur.u64()?)),
        AttrKind::UInt8 => RawValue::Final(AttrValue::UInt8(cur.u8()?)),
    };
    Ok(value)
}

fn read_binary_value(
    cur: &mut Cursor,
    table: &[String],
    wide_refs: bool,
    mode: StrMode,
    kind: AttrKind,
    array: bool,
) -> Result<RawValue> {
    if !array {
        return read_binary_scalar(cur, table, wide_refs, mode, kind, false);
    }
    let count = cur.i32()?;
    if !(0..=ARRAY_COUNT_MAX).contains(&count) || count as usize > cur.remaining() {
        return Err(truncated(format!(
            "array of {count} elements overruns the file ({} bytes remain)",
            cur.remaining()
        )));
    }
    let mut values = Vec::with_capacity(count as usize);
    for _ in 0..count {
        match read_binary_scalar(cur, table, wide_refs, mode, kind, true)? {
            RawValue::Final(value) => values.push(value),
            RawValue::Index(index) => values.push(AttrValue::Int(index)),
        }
    }
    // Element indices inside arrays are parked as Int and
    // rewritten by the resolve pass, which knows the array's
    // kind from its RawAttr.
    Ok(RawValue::Final(AttrValue::Array(values)))
}

fn read_binary_attr(
    cur: &mut Cursor,
    version: u32,
    table: &[String],
    wide_refs: bool,
    mode: StrMode,
    name: String,
) -> Result<RawAttr> {
    let type_id = cur.u8()?;
    let in_range = if version == 9 {
        (1..=16).contains(&type_id) || (33..=48).contains(&type_id)
    } else {
        (1..=28).contains(&type_id)
    };
    if !in_range {
        return Err(unsupported(format!(
            "attribute type id {type_id} is not a DMX type in binary {version}"
        )));
    }
    let (kind, array) = if version == 9 && type_id >= 33 {
        (AttrKind::from_binary_id(type_id - 32, version)?, true)
    } else if version != 9 && type_id >= 15 {
        (AttrKind::from_binary_id(type_id - 14, version)?, true)
    } else {
        (AttrKind::from_binary_id(type_id, version)?, false)
    };
    let value = read_binary_value(cur, table, wide_refs, mode, kind, array)?;
    Ok(RawAttr {
        name,
        kind,
        array,
        value,
    })
}

fn resolve_raw(raw: RawValue, headers: &[Element]) -> Result<AttrValue> {
    match raw {
        RawValue::Final(value) => Ok(value),
        RawValue::Index(index) => {
            let target = headers.get(index as usize).ok_or_else(|| {
                unsupported(format!(
                    "element reference index {index} out of range ({} elements)",
                    headers.len()
                ))
            })?;
            Ok(AttrValue::Ref(target.id.clone()))
        }
    }
}

fn resolve_raw_attr(raw: RawAttr, headers: &[Element]) -> Result<Attr> {
    let value = match raw.value {
        RawValue::Final(AttrValue::Array(values)) if raw.kind == AttrKind::Element => {
            let mut resolved = Vec::with_capacity(values.len());
            for value in values {
                match value {
                    AttrValue::Int(index) => {
                        let target = headers.get(index as usize).ok_or_else(|| {
                            unsupported(format!(
                                "element reference index {index} out of range ({} elements)",
                                headers.len()
                            ))
                        })?;
                        resolved.push(AttrValue::Ref(target.id.clone()));
                    }
                    other => resolved.push(other),
                }
            }
            AttrValue::Array(resolved)
        }
        other => resolve_raw(other, headers)?,
    };
    Ok(Attr {
        name: raw.name,
        kind: raw.kind,
        array: raw.array,
        value,
    })
}

fn parse_binary(header: &Header, body: &[u8]) -> Result<DmxFile> {
    let version = header.encoding_version;
    let wide_refs = matches!(version, 5 | 9);
    let mut cur = Cursor::new(body, "binary body");

    // Prefix elements (binary 9 only) precede the string
    // table; their strings are always inline.
    let mut prefix_attrs = None;
    if version == 9 {
        let prefix_count = cur.i32()?;
        if prefix_count < 0 || prefix_count as usize > cur.remaining() {
            return Err(truncated(format!(
                "prefix element count {prefix_count} overruns the file"
            )));
        }
        let mut all = Vec::new();
        for _ in 0..prefix_count {
            let attr_count = cur.i32()?;
            if attr_count < 0 || attr_count as usize > cur.remaining() {
                return Err(truncated(format!(
                    "prefix attribute count {attr_count} overruns the file"
                )));
            }
            for _ in 0..attr_count {
                let name = cur.cstring()?;
                all.push(read_binary_attr(
                    &mut cur,
                    version,
                    &[],
                    wide_refs,
                    StrMode::Inline,
                    name,
                )?);
            }
        }
        prefix_attrs = Some(all);
    }

    // String table (version 2+).
    let mut table: Vec<String> = Vec::new();
    if version >= 2 {
        let count = if version <= 3 {
            i32::from(cur.i16()?)
        } else {
            cur.i32()?
        };
        if count < 0 || count as usize > cur.remaining() {
            return Err(truncated(format!(
                "string table count {count} overruns the file"
            )));
        }
        table.reserve(count as usize);
        for _ in 0..count {
            table.push(cur.cstring()?);
        }
    }

    // Element index.
    let element_count = cur.i32()?;
    if element_count < 0 || element_count as usize > cur.remaining() {
        return Err(truncated(format!(
            "element count {element_count} overruns the file"
        )));
    }
    let mut elements: Vec<Element> = Vec::with_capacity(element_count as usize);
    for _ in 0..element_count {
        let ty = if version == 1 {
            cur.cstring()?
        } else {
            cur.string_ref(&table, wide_refs)?
        };
        let name = if version <= 3 {
            cur.cstring()?
        } else {
            cur.string_ref(&table, wide_refs)?
        };
        let raw_id = cur.take(16)?;
        let mut id_bytes = [0u8; 16];
        id_bytes.copy_from_slice(raw_id);
        elements.push(Element {
            ty,
            name,
            id: guid_text(&id_bytes),
            attrs: Vec::new(),
        });
    }

    // Element bodies, in index order.
    let body_mode = if version >= 4 {
        StrMode::Table
    } else {
        StrMode::Inline
    };
    for index in 0..element_count as usize {
        let attr_count = cur.i32()?;
        if attr_count < 0 || attr_count as usize > cur.remaining() {
            return Err(truncated(format!(
                "attribute count {attr_count} on element {index} overruns the file"
            )));
        }
        let mut raw_attrs = Vec::with_capacity(attr_count as usize);
        for _ in 0..attr_count {
            let name = if version == 1 {
                cur.cstring()?
            } else {
                cur.string_ref(&table, wide_refs)?
            };
            raw_attrs.push(read_binary_attr(
                &mut cur, version, &table, wide_refs, body_mode, name,
            )?);
        }
        let mut attrs = Vec::with_capacity(raw_attrs.len());
        for raw in raw_attrs {
            attrs.push(resolve_raw_attr(raw, &elements)?);
        }
        elements[index].attrs = attrs;
    }

    // Prefix element references resolve against the index.
    let prefix_attrs = match prefix_attrs {
        None => None,
        Some(raw_attrs) => {
            let mut attrs = Vec::with_capacity(raw_attrs.len());
            for raw in raw_attrs {
                attrs.push(resolve_raw_attr(raw, &elements)?);
            }
            Some(attrs)
        }
    };

    Ok(DmxFile {
        encoding: header.encoding.clone(),
        encoding_version: version,
        format: header.format.clone(),
        format_version: header.format_version,
        prefix_attrs,
        elements,
        root: 0,
    })
}

// ----------------------------------------------------------------
// keyvalues2 (text) encoding
// ----------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Str(String),
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
}

fn tokenize(bytes: &[u8]) -> Result<Vec<Tok>> {
    let mut toks = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b' ' | b'\t' | b'\r' | b'\n' => pos += 1,
            b'{' => {
                toks.push(Tok::LBrace);
                pos += 1;
            }
            b'}' => {
                toks.push(Tok::RBrace);
                pos += 1;
            }
            b'[' => {
                toks.push(Tok::LBracket);
                pos += 1;
            }
            b']' => {
                toks.push(Tok::RBracket);
                pos += 1;
            }
            b',' => {
                toks.push(Tok::Comma);
                pos += 1;
            }
            b'"' => {
                pos += 1;
                let mut text = Vec::new();
                let mut closed = false;
                while pos < bytes.len() {
                    match bytes[pos] {
                        b'"' => {
                            closed = true;
                            pos += 1;
                            break;
                        }
                        b'\\' if pos + 1 < bytes.len() => {
                            text.push(bytes[pos + 1]);
                            pos += 2;
                        }
                        byte => {
                            text.push(byte);
                            pos += 1;
                        }
                    }
                }
                if !closed {
                    return Err(truncated(
                        "unterminated quoted string in keyvalues2 stream".to_string(),
                    ));
                }
                toks.push(Tok::Str(String::from_utf8(text).map_err(|_| {
                    unsupported("invalid UTF-8 in a keyvalues2 string".to_string())
                })?));
            }
            other => {
                return Err(unsupported(format!(
                    "unexpected byte 0x{other:02x} in keyvalues2 stream"
                )));
            }
        }
    }
    Ok(toks)
}

struct TextParser {
    toks: Vec<Tok>,
    pos: usize,
    /// All elements, in encounter order (root first, then
    /// inlined children depth-first, then later top-level
    /// blocks) — the text encoding's physical order.
    elements: Vec<Element>,
}

impl TextParser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Result<Tok> {
        let tok = self
            .toks
            .get(self.pos)
            .cloned()
            .ok_or_else(|| truncated("keyvalues2 stream ends inside an element".to_string()))?;
        self.pos += 1;
        Ok(tok)
    }

    fn expect_str(&mut self) -> Result<String> {
        match self.next()? {
            Tok::Str(text) => Ok(text),
            other => Err(unsupported(format!(
                "expected a quoted string in keyvalues2 stream, found {other:?}"
            ))),
        }
    }

    fn expect(&mut self, tok: Tok) -> Result<()> {
        let found = self.next()?;
        if found == tok {
            Ok(())
        } else {
            Err(unsupported(format!(
                "expected {tok:?} in keyvalues2 stream, found {found:?}"
            )))
        }
    }

    /// Parse one `"<type>" { ... }` block (the type token is
    /// already consumed) and register the element.
    fn parse_element_block(&mut self, ty: String) -> Result<usize> {
        self.expect(Tok::LBrace)?;
        let mut element = Element {
            ty,
            name: String::new(),
            id: String::new(),
            attrs: Vec::new(),
        };
        loop {
            match self.next()? {
                Tok::RBrace => break,
                Tok::Str(attr_name) => {
                    if attr_name == "id" {
                        let marker = self.expect_str()?;
                        if marker != "elementid" {
                            return Err(unsupported(format!(
                                "element id line carries marker {marker:?}, not \"elementid\""
                            )));
                        }
                        element.id = self.expect_str()?.to_lowercase();
                        continue;
                    }
                    let type_token = self.expect_str()?;
                    if type_token == "element" {
                        let target = self.expect_str()?;
                        let value = if target.is_empty() {
                            AttrValue::Null
                        } else {
                            AttrValue::Ref(target.to_lowercase())
                        };
                        element.attrs.push(Attr {
                            name: attr_name,
                            kind: AttrKind::Element,
                            array: false,
                            value,
                        });
                        continue;
                    }
                    if let Some(kind) = text_type_token(&type_token) {
                        let (kind, array) = kind;
                        let value = self.parse_text_value(kind, array)?;
                        if attr_name == "name" && kind == AttrKind::Str && !array {
                            if let AttrValue::Str(name) = &value {
                                element.name = name.clone();
                            }
                            continue;
                        }
                        element.attrs.push(Attr {
                            name: attr_name,
                            kind,
                            array,
                            value,
                        });
                        continue;
                    }
                    // The type token is a class name: an
                    // inlined child element.
                    let child = self.parse_element_block(type_token)?;
                    let child_id = self.elements[child].id.clone();
                    element.attrs.push(Attr {
                        name: attr_name,
                        kind: AttrKind::Element,
                        array: false,
                        value: AttrValue::Ref(child_id),
                    });
                }
                other => {
                    return Err(unsupported(format!(
                        "unexpected token {other:?} inside an element block"
                    )));
                }
            }
        }
        self.elements.push(element);
        Ok(self.elements.len() - 1)
    }

    fn parse_text_value(&mut self, kind: AttrKind, array: bool) -> Result<AttrValue> {
        if !array {
            if kind == AttrKind::Element {
                // Handled by the caller (reference or inline
                // block); a bare scalar element token here is
                // a malformed file.
                return Err(unsupported(
                    "element attribute without a reference or block".to_string(),
                ));
            }
            let text = self.expect_str()?;
            return parse_text_scalar(kind, &text);
        }
        self.expect(Tok::LBracket)?;
        let mut values = Vec::new();
        loop {
            match self.peek().cloned() {
                Some(Tok::RBracket) => {
                    self.pos += 1;
                    break;
                }
                Some(Tok::Comma) => {
                    self.pos += 1;
                }
                Some(Tok::Str(token)) => {
                    if kind == AttrKind::Element {
                        if token == "element" {
                            self.pos += 1;
                            let target = self.expect_str()?;
                            values.push(if target.is_empty() {
                                AttrValue::Null
                            } else {
                                AttrValue::Ref(target.to_lowercase())
                            });
                        } else {
                            // Inline child element block.
                            self.pos += 1;
                            let child = self.parse_element_block(token)?;
                            let child_id = self.elements[child].id.clone();
                            values.push(AttrValue::Ref(child_id));
                        }
                    } else {
                        self.pos += 1;
                        values.push(parse_text_scalar(kind, &token)?);
                    }
                }
                Some(other) => {
                    return Err(unsupported(format!(
                        "unexpected token {other:?} inside an array value"
                    )));
                }
                None => {
                    return Err(truncated(
                        "keyvalues2 stream ends inside an array".to_string(),
                    ));
                }
            }
        }
        Ok(AttrValue::Array(values))
    }
}

/// Resolve a keyvalues2 type token to (kind, is_array).
fn text_type_token(token: &str) -> Option<(AttrKind, bool)> {
    if let Some(base) = token.strip_suffix("_array") {
        AttrKind::from_text_name(base).map(|kind| (kind, true))
    } else {
        AttrKind::from_text_name(token).map(|kind| (kind, false))
    }
}

fn parse_text_scalar(kind: AttrKind, text: &str) -> Result<AttrValue> {
    let bad = |what: &str| {
        unsupported(format!(
            "unparsable {what} value {text:?} in keyvalues2 stream"
        ))
    };
    let value = match kind {
        AttrKind::Element => {
            return Err(unsupported(
                "element value in a scalar position".to_string(),
            ));
        }
        AttrKind::Int => AttrValue::Int(text.parse::<i32>().map_err(|_| bad("int"))?),
        AttrKind::Float => AttrValue::Float(text.parse::<f32>().map_err(|_| bad("float"))?),
        AttrKind::Bool => match text {
            "0" => AttrValue::Bool(false),
            "1" => AttrValue::Bool(true),
            _ => return Err(bad("bool")),
        },
        AttrKind::Str => AttrValue::Str(text.to_string()),
        AttrKind::Binary => {
            let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            if !compact.len().is_multiple_of(2) {
                return Err(bad("binary (odd hex length)"));
            }
            let mut bytes = Vec::with_capacity(compact.len() / 2);
            let raw = compact.as_bytes();
            for pair in raw.chunks(2) {
                let hex = std::str::from_utf8(pair).map_err(|_| bad("binary"))?;
                bytes.push(u8::from_str_radix(hex, 16).map_err(|_| bad("binary"))?);
            }
            AttrValue::Binary(bytes)
        }
        AttrKind::Time => {
            let seconds: f64 = text.parse().map_err(|_| bad("time"))?;
            AttrValue::Time((seconds * 10_000.0).round() as i64)
        }
        AttrKind::Color => {
            let parts: Vec<&str> = text.split_whitespace().collect();
            if parts.len() != 4 {
                return Err(bad("color"));
            }
            let mut rgba = [0u8; 4];
            for (slot, part) in rgba.iter_mut().zip(parts.iter()) {
                *slot = part.parse::<u8>().map_err(|_| bad("color"))?;
            }
            AttrValue::Color(rgba)
        }
        AttrKind::Vector2 => {
            let v = parse_floats::<2>(text).ok_or_else(|| bad("vector2"))?;
            AttrValue::Vec2(v)
        }
        AttrKind::Vector3 => {
            let v = parse_floats::<3>(text).ok_or_else(|| bad("vector3"))?;
            AttrValue::Vec3(v)
        }
        AttrKind::Vector4 => {
            let v = parse_floats::<4>(text).ok_or_else(|| bad("vector4"))?;
            AttrValue::Vec4(v)
        }
        AttrKind::QAngle => {
            let v = parse_floats::<3>(text).ok_or_else(|| bad("qangle"))?;
            AttrValue::QAngle(v)
        }
        AttrKind::Quaternion => {
            let v = parse_floats::<4>(text).ok_or_else(|| bad("quaternion"))?;
            AttrValue::Quat(v)
        }
        AttrKind::Matrix => {
            let v = parse_floats::<16>(text).ok_or_else(|| bad("matrix"))?;
            AttrValue::Matrix(v)
        }
        AttrKind::UInt64 => {
            let parsed = if let Some(hex) = text.strip_prefix("0x") {
                u64::from_str_radix(hex, 16)
            } else {
                text.parse::<u64>()
            };
            AttrValue::UInt64(parsed.map_err(|_| bad("uint64"))?)
        }
        AttrKind::UInt8 => AttrValue::UInt8(text.parse::<u8>().map_err(|_| bad("uint8"))?),
    };
    Ok(value)
}

fn parse_floats<const N: usize>(text: &str) -> Option<[f32; N]> {
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() != N {
        return None;
    }
    let mut out = [0.0f32; N];
    for (slot, part) in out.iter_mut().zip(parts.iter()) {
        *slot = part.parse::<f32>().ok()?;
    }
    Some(out)
}

fn parse_text(header: &Header, body: &[u8]) -> Result<DmxFile> {
    let toks = tokenize(body)?;
    let mut parser = TextParser {
        toks,
        pos: 0,
        elements: Vec::new(),
    };
    let mut prefix_attrs = None;
    let mut root = None;
    while let Some(tok) = parser.peek().cloned() {
        let ty = match tok {
            Tok::Str(text) => {
                parser.pos += 1;
                text
            }
            other => {
                return Err(unsupported(format!(
                    "expected an element type at the top level of a keyvalues2 file, \
                     found {other:?}"
                )));
            }
        };
        if ty == "$prefix_element$" && prefix_attrs.is_none() && parser.elements.is_empty() {
            // A prefix block holds attributes only; parse it
            // through a scratch element and keep its attrs.
            let scratch = parser.parse_element_block(ty)?;
            prefix_attrs = Some(parser.elements.remove(scratch).attrs);
            continue;
        }
        let index = parser.parse_element_block(ty)?;
        if root.is_none() {
            root = Some(index);
        }
    }
    if parser.elements.is_empty() {
        return Err(unsupported(
            "keyvalues2 file carries no root element".to_string(),
        ));
    }
    Ok(DmxFile {
        encoding: header.encoding.clone(),
        encoding_version: header.encoding_version,
        format: header.format.clone(),
        format_version: header.format_version,
        prefix_attrs,
        elements: parser.elements,
        root: root.unwrap_or(0),
    })
}

fn parse_dmx(bytes: &[u8]) -> Result<DmxFile> {
    let header = parse_header(bytes)?;
    let body = &bytes[header.body_offset..];
    if matches!(header.encoding.as_str(), "binary" | "binary_seqids") {
        parse_binary(&header, body)
    } else {
        parse_text(&header, body)
    }
}

// ----------------------------------------------------------------
// Census
// ----------------------------------------------------------------

fn as_str(value: &AttrValue) -> Option<&str> {
    match value {
        AttrValue::Str(text) => Some(text),
        _ => None,
    }
}

fn as_bool(value: &AttrValue) -> Option<bool> {
    match value {
        AttrValue::Bool(flag) => Some(*flag),
        _ => None,
    }
}

fn as_array(value: &AttrValue) -> Option<&Vec<AttrValue>> {
    match value {
        AttrValue::Array(values) => Some(values),
        _ => None,
    }
}

/// The GUIDs an element-typed attribute points at, in order
/// (empty for non-element attributes).
fn ref_values(attr: &Attr) -> Vec<&AttrValue> {
    if attr.kind != AttrKind::Element {
        return Vec::new();
    }
    match &attr.value {
        AttrValue::Array(values) => values.iter().collect(),
        value => vec![value],
    }
}

struct Index<'f> {
    by_id: BTreeMap<String, &'f Element>,
    duplicates: usize,
}

impl<'f> Index<'f> {
    fn build(file: &'f DmxFile) -> Index<'f> {
        let mut by_id: BTreeMap<String, &Element> = BTreeMap::new();
        let mut duplicates = 0usize;
        for element in &file.elements {
            if element.id.is_empty() {
                continue;
            }
            if by_id.insert(element.id.clone(), element).is_some() {
                duplicates += 1;
            }
        }
        Index { by_id, duplicates }
    }

    fn resolve<'v>(&self, value: &'v AttrValue) -> Option<&'f Element> {
        match value {
            AttrValue::Ref(id) => self.by_id.get(id).copied(),
            _ => None,
        }
    }
}

/// Canonical byte form of a non-element value, the shared
/// contract with the differential oracle's dump: integers
/// little-endian, floats as their IEEE bits, strings and
/// binary blobs length-prefixed, arrays as the concatenation
/// of their elements' forms.
fn canonical_bytes(value: &AttrValue, out: &mut Vec<u8>) {
    match value {
        AttrValue::Null => {}
        AttrValue::Ref(_) | AttrValue::Stub(_) => {}
        AttrValue::Int(v) => out.extend_from_slice(&v.to_le_bytes()),
        AttrValue::Float(v) => out.extend_from_slice(&v.to_bits().to_le_bytes()),
        AttrValue::Bool(v) => out.push(u8::from(*v)),
        AttrValue::Str(v) => {
            out.extend_from_slice(&(v.len() as u32).to_le_bytes());
            out.extend_from_slice(v.as_bytes());
        }
        AttrValue::Binary(v) => {
            out.extend_from_slice(&(v.len() as u32).to_le_bytes());
            out.extend_from_slice(v);
        }
        AttrValue::Time(v) => out.extend_from_slice(&v.to_le_bytes()),
        AttrValue::Color(v) => out.extend_from_slice(v),
        AttrValue::Vec2(v) => {
            for cell in v {
                out.extend_from_slice(&cell.to_bits().to_le_bytes());
            }
        }
        AttrValue::Vec3(v) | AttrValue::QAngle(v) => {
            for cell in v {
                out.extend_from_slice(&cell.to_bits().to_le_bytes());
            }
        }
        AttrValue::Vec4(v) | AttrValue::Quat(v) => {
            for cell in v {
                out.extend_from_slice(&cell.to_bits().to_le_bytes());
            }
        }
        AttrValue::Matrix(v) => {
            for cell in v {
                out.extend_from_slice(&cell.to_bits().to_le_bytes());
            }
        }
        AttrValue::UInt64(v) => out.extend_from_slice(&v.to_le_bytes()),
        AttrValue::UInt8(v) => out.push(*v),
        AttrValue::Array(values) => {
            for value in values {
                canonical_bytes(value, out);
            }
        }
    }
}

fn value_sig(value: &AttrValue) -> String {
    let mut bytes = Vec::new();
    canonical_bytes(value, &mut bytes);
    let digest = sha2::Sha256::digest(&bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn ref_label(value: &AttrValue, index: &Index) -> Value {
    match value {
        AttrValue::Null => Value::Null,
        AttrValue::Ref(id) => {
            // A reference to a GUID the file does not define
            // is an external (stub) reference, per the spec;
            // the census's reference accounting counts it the
            // same way, and the differential must agree.
            if index.by_id.contains_key(id) {
                json!(id)
            } else {
                json!(format!("stub:{id}"))
            }
        }
        AttrValue::Stub(id) => json!(format!("stub:{id}")),
        _ => Value::Null,
    }
}

fn ref_label_text(value: &AttrValue, index: &Index) -> String {
    match value {
        AttrValue::Ref(id) => {
            if index.by_id.contains_key(id) {
                id.clone()
            } else {
                format!("stub:{id}")
            }
        }
        AttrValue::Stub(id) => format!("stub:{id}"),
        _ => String::new(),
    }
}

/// The per-element differential dump: the exact shape the
/// Datamodel.NET oracle harness emits, so the gate differ is
/// a mechanical JSON comparison keyed by element GUID.
fn differential(file: &DmxFile) -> Value {
    let index = Index::build(file);
    let mut elements = Vec::with_capacity(file.elements.len());
    for element in &file.elements {
        let mut attrs = Vec::with_capacity(element.attrs.len());
        for attr in &element.attrs {
            let type_name = if attr.array {
                format!("{}_array", attr.kind.name())
            } else {
                attr.kind.name().to_string()
            };
            let mut entry = json!({"name": attr.name, "type": type_name});
            if attr.kind == AttrKind::Element {
                if attr.array {
                    let refs: Vec<Value> = ref_values(attr)
                        .iter()
                        .map(|v| ref_label(v, &index))
                        .collect();
                    let mut bytes = Vec::new();
                    for value in ref_values(attr) {
                        let label = ref_label_text(value, &index);
                        bytes.extend_from_slice(&(label.len() as u32).to_le_bytes());
                        bytes.extend_from_slice(label.as_bytes());
                    }
                    let digest = sha2::Sha256::digest(&bytes);
                    let sig: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
                    entry["count"] = json!(refs.len());
                    entry["refs"] = json!(refs);
                    entry["sig"] = json!(sig);
                } else {
                    entry["ref"] = ref_label(&attr.value, &index);
                }
            } else if attr.array {
                entry["count"] = json!(as_array(&attr.value).map_or(0, Vec::len));
                entry["sig"] = json!(value_sig(&attr.value));
            } else {
                entry["sig"] = json!(value_sig(&attr.value));
            }
            attrs.push(entry);
        }
        elements.push(json!({
            "id": element.id,
            "type": element.ty,
            "name": element.name,
            "attributes": attrs,
        }));
    }
    json!({"elements": elements})
}

fn capped_names(names: &[String]) -> (Vec<String>, bool) {
    if names.len() > NAME_LIST_CAP {
        (names[..NAME_LIST_CAP].to_vec(), true)
    } else {
        (names.to_vec(), false)
    }
}

/// Statistics for one `Dme*Log` element: total keys across
/// its layers, the first and last key times in seconds, and
/// the value kind its layers carry. Layer `times` arrays
/// are read as datamodel time units (1/10000 s) whether the
/// file stored them as `time` or — as the Source 1 writers
/// did — as `int`.
fn log_stats(index: &Index, log: &Element) -> (usize, Option<f64>, Option<f64>, Option<String>) {
    let mut keys = 0usize;
    let mut first: Option<i64> = None;
    let mut last: Option<i64> = None;
    let mut value_type = None;
    if let Some(layers) = log.attr("layers") {
        for layer_ref in ref_values(layers) {
            let Some(layer) = index.resolve(layer_ref) else {
                continue;
            };
            let mut layer_keys = 0usize;
            if let Some(times) = layer.attr("times")
                && let Some(values) = as_array(&times.value)
            {
                layer_keys = values.len();
                for value in values {
                    let unit = match value {
                        AttrValue::Time(unit) => Some(*unit),
                        AttrValue::Int(unit) => Some(i64::from(*unit)),
                        _ => None,
                    };
                    if let Some(unit) = unit {
                        first = Some(first.map_or(unit, |f: i64| f.min(unit)));
                        last = Some(last.map_or(unit, |l: i64| l.max(unit)));
                    }
                }
            }
            if let Some(values) = layer.attr("values") {
                value_type = Some(if values.array {
                    format!("{}_array", values.kind.name())
                } else {
                    values.kind.name().to_string()
                });
                if layer_keys == 0
                    && let Some(items) = as_array(&values.value)
                {
                    layer_keys = items.len();
                }
            }
            keys += layer_keys;
        }
    }
    (
        keys,
        first.map(|unit| unit as f64 / 10_000.0),
        last.map(|unit| unit as f64 / 10_000.0),
        value_type,
    )
}

fn census(file: &DmxFile) -> Value {
    let index = Index::build(file);
    let mut type_hist: BTreeMap<String, usize> = BTreeMap::new();
    let mut attr_hist: BTreeMap<String, usize> = BTreeMap::new();
    let mut attributes_total = 0usize;
    let mut array_items_total = 0usize;
    let mut refs_resolved = 0usize;
    let mut refs_null = 0usize;
    let mut refs_stub = 0usize;
    for element in &file.elements {
        *type_hist.entry(element.ty.clone()).or_default() += 1;
        for attr in &element.attrs {
            attributes_total += 1;
            let key = if attr.array {
                format!("{}_array", attr.kind.name())
            } else {
                attr.kind.name().to_string()
            };
            *attr_hist.entry(key).or_default() += 1;
            if let Some(values) = as_array(&attr.value) {
                array_items_total += values.len();
            }
            for value in ref_values(attr) {
                match value {
                    AttrValue::Null => refs_null += 1,
                    AttrValue::Stub(_) => refs_stub += 1,
                    AttrValue::Ref(id) => {
                        if index.by_id.contains_key(id) {
                            refs_resolved += 1;
                        } else {
                            refs_stub += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // Breadth-first depth from the root over resolved
    // references (the graph may cycle; BFS is the bounded,
    // deterministic depth notion).
    let mut max_depth = 0usize;
    {
        let root_el = &file.elements[file.root];
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut queue: std::collections::VecDeque<(&Element, usize)> =
            std::collections::VecDeque::from([(root_el, 0)]);
        seen.insert(root_el.id.clone(), 0);
        while let Some((element, depth)) = queue.pop_front() {
            max_depth = max_depth.max(depth);
            for attr in &element.attrs {
                for value in ref_values(attr) {
                    if let Some(target) = index.resolve(value)
                        && !target.id.is_empty()
                        && !seen.contains_key(&target.id)
                    {
                        seen.insert(target.id.clone(), depth + 1);
                        queue.push_back((target, depth + 1));
                    }
                }
            }
        }
    }

    let root_el = &file.elements[file.root];
    let mut document = json!({
        "format": "DMX (Valve Datamodel eXchange)",
        "encoding": file.encoding,
        "encoding_version": file.encoding_version,
        "format_name": file.format,
        "format_version": file.format_version,
        "root": {"type": root_el.ty, "name": root_el.name},
        "elements": {
            "count": file.elements.len(),
            "types": type_hist,
            "attributes_total": attributes_total,
            "attribute_types": attr_hist,
            "array_items_total": array_items_total,
        },
        "references": {
            "resolved": refs_resolved,
            "null": refs_null,
            "stub": refs_stub,
            "duplicate_ids": index.duplicates,
        },
        "max_depth_bfs": max_depth,
        "prefix_element": file.prefix_attrs.as_ref().map(|attrs| {
            json!({"attributes": attrs.iter().map(|attr| {
                json!({"name": attr.name, "type": if attr.array {
                    format!("{}_array", attr.kind.name())
                } else {
                    attr.kind.name().to_string()
                }})
            }).collect::<Vec<_>>()})
        }),
    });

    // ---- model section -------------------------------------
    let joints: Vec<&Element> = file
        .elements
        .iter()
        .filter(|el| el.ty == "DmeJoint")
        .collect();
    let operators: Vec<&Element> = file
        .elements
        .iter()
        .filter(|el| el.ty == "DmeCombinationOperator")
        .collect();
    let delta_states: Vec<&Element> = file
        .elements
        .iter()
        .filter(|el| el.ty == "DmeVertexDeltaData")
        .collect();
    if !joints.is_empty() || !operators.is_empty() || !delta_states.is_empty() {
        let (joint_names, joint_capped) =
            capped_names(&joints.iter().map(|el| el.name.clone()).collect::<Vec<_>>());
        let mut model = json!({
            "joints": {"count": joints.len(), "names": joint_names, "names_capped": joint_capped},
            "meshes": type_hist.get("DmeMesh").copied().unwrap_or(0),
            "vertex_data": type_hist.get("DmeVertexData").copied().unwrap_or(0),
        });
        if !operators.is_empty() {
            let mut ops = Vec::new();
            let mut control_total = 0usize;
            let mut raw_total = 0usize;
            for op in &operators {
                let mut controls = Vec::new();
                if let Some(controls_attr) = op.attr("controls") {
                    for value in ref_values(controls_attr) {
                        if let Some(control) = index.resolve(value) {
                            let raw_names: Vec<String> = control
                                .attr("rawControlNames")
                                .and_then(|attr| as_array(&attr.value))
                                .map(|values| {
                                    values
                                        .iter()
                                        .filter_map(|v| as_str(v).map(str::to_string))
                                        .collect()
                                })
                                .unwrap_or_default();
                            control_total += 1;
                            raw_total += raw_names.len();
                            controls.push(json!({
                                "name": control.name,
                                "raw_names": raw_names,
                                "stereo": control.attr("stereo").and_then(|a| as_bool(&a.value)),
                                "eyelid": control.attr("eyelid").and_then(|a| as_bool(&a.value)),
                                "wrinkle_scales": control.attr("wrinkleScales")
                                    .and_then(|a| as_array(&a.value)).map_or(0, Vec::len),
                            }));
                        }
                    }
                }
                let side = |name: &str| -> Value {
                    let mut names = Vec::new();
                    if let Some(attr) = op.attr(name) {
                        for value in ref_values(attr) {
                            if let Some(target) = index.resolve(value) {
                                names.push(target.name.clone());
                            }
                        }
                    }
                    json!({"count": names.len(), "names": names})
                };
                ops.push(json!({
                    "controls": controls,
                    "dominators": side("dominators"),
                    "targets": side("targets"),
                }));
            }
            model["combination"] = json!({
                "operators": ops,
                "control_count": control_total,
                "raw_control_count": raw_total,
            });
        }
        if !delta_states.is_empty() {
            let mut states = Vec::new();
            let mut corrected = 0usize;
            let mut total_vertices = 0usize;
            for state in &delta_states {
                let is_corrected = state
                    .attr("corrected")
                    .and_then(|attr| as_bool(&attr.value))
                    .unwrap_or(false);
                if is_corrected {
                    corrected += 1;
                }
                let delta_vertices = state
                    .attr("positionsIndices")
                    .and_then(|attr| as_array(&attr.value))
                    .map_or(0, Vec::len);
                total_vertices += delta_vertices;
                let wrinkle_deltas = state
                    .attr("wrinkleIndices")
                    .and_then(|attr| as_array(&attr.value))
                    .map_or(0, Vec::len);
                let vertex_format: Vec<String> = state
                    .attr("vertexFormat")
                    .and_then(|attr| as_array(&attr.value))
                    .map(|values| {
                        values
                            .iter()
                            .filter_map(|v| as_str(v).map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                states.push(json!({
                    "name": state.name,
                    "corrected": is_corrected,
                    "vertex_format": vertex_format,
                    "delta_vertices": delta_vertices,
                    "wrinkle_deltas": wrinkle_deltas,
                }));
            }
            model["delta_states"] = json!({
                "count": states.len(),
                "corrected_count": corrected,
                "total_delta_vertices": total_vertices,
                "states": states,
            });
        }
        document["model"] = model;
    }

    // ---- animation section ---------------------------------
    let channels: Vec<&Element> = file
        .elements
        .iter()
        .filter(|el| el.ty == "DmeChannel")
        .collect();
    if !channels.is_empty() {
        let control_names: Vec<String> = operators
            .iter()
            .flat_map(|op| {
                op.attr("controls")
                    .map(|attr| {
                        ref_values(attr)
                            .iter()
                            .filter_map(|v| index.resolve(v).map(|el| el.name.clone()))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            })
            .collect();
        let mut channel_rows = Vec::new();
        let mut class_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_keys = 0usize;
        for channel in &channels {
            let to_attribute = channel
                .attr("toAttribute")
                .and_then(|attr| as_str(&attr.value))
                .unwrap_or("")
                .to_string();
            let to_element = channel
                .attr("toElement")
                .and_then(|attr| index.resolve(&attr.value));
            let class = if to_attribute == "position" || to_attribute == "orientation" {
                "transform"
            } else if to_attribute.to_lowercase().contains("flex")
                || to_element.map(|el| el.ty.as_str()) == Some("DmeCombinationInputControl")
                || control_names.iter().any(|name| name == &channel.name)
            {
                "flex"
            } else {
                "other"
            };
            *class_counts.entry(class.to_string()).or_default() += 1;
            let (log_type, keys, first, last, value_type) = match channel.attr("log") {
                Some(log_attr) => match index.resolve(&log_attr.value) {
                    Some(log) => {
                        let (keys, first, last, value_type) = log_stats(&index, log);
                        (Some(log.ty.clone()), keys, first, last, value_type)
                    }
                    None => (None, 0, None, None, None),
                },
                None => (None, 0, None, None, None),
            };
            total_keys += keys;
            channel_rows.push(json!({
                "name": channel.name,
                "to_attribute": to_attribute,
                "to_element_type": to_element.map(|el| el.ty.clone()),
                "to_element_name": to_element.map(|el| el.name.clone()),
                "class": class,
                "mode": channel.attr("mode").and_then(|attr| match &attr.value {
                    AttrValue::Int(mode) => Some(*mode),
                    _ => None,
                }),
                "log_type": log_type,
                "keys": keys,
                "first_time_s": first,
                "last_time_s": last,
                "value_type": value_type,
            }));
        }
        let clips: Vec<Value> = file
            .elements
            .iter()
            .filter(|el| el.ty == "DmeChannelsClip")
            .map(|clip| {
                let mut count = 0usize;
                for attr in &clip.attrs {
                    for value in ref_values(attr) {
                        if let Some(target) = index.resolve(value)
                            && target.ty == "DmeChannel"
                        {
                            count += 1;
                        }
                    }
                }
                json!({"name": clip.name, "channel_count": count})
            })
            .collect();
        document["animation"] = json!({
            "clips": clips,
            "channels": channel_rows,
            "channel_classes": class_counts,
            "total_keys": total_keys,
        });
    }

    // ---- session section -----------------------------------
    let film_clips: Vec<String> = file
        .elements
        .iter()
        .filter(|el| el.ty == "DmeFilmClip" || el.ty == "DmeMovieClip")
        .map(|el| el.name.clone())
        .collect();
    let animation_sets: Vec<String> = file
        .elements
        .iter()
        .filter(|el| el.ty == "DmeAnimationSet")
        .map(|el| el.name.clone())
        .collect();
    let cameras: Vec<String> = file
        .elements
        .iter()
        .filter(|el| el.ty == "DmeCamera")
        .map(|el| el.name.clone())
        .collect();
    let lights: Vec<Value> = file
        .elements
        .iter()
        .filter(|el| el.ty.contains("Light"))
        .map(|el| json!({"name": el.name, "type": el.ty}))
        .collect();
    if file.format == "sfm_session"
        || !film_clips.is_empty()
        || !animation_sets.is_empty()
        || !cameras.is_empty()
        || !lights.is_empty()
    {
        document["session"] = json!({
            "format_is_session": file.format == "sfm_session",
            "film_clips": film_clips,
            "animation_sets": animation_sets,
            "cameras": cameras,
            "lights": lights,
        });
    }

    // ---- flex mentions (any vocabulary) --------------------
    let mut flex_types: BTreeMap<String, usize> = BTreeMap::new();
    let mut flex_attrs: BTreeMap<String, usize> = BTreeMap::new();
    for element in &file.elements {
        if element.ty.to_lowercase().contains("flex") {
            *flex_types.entry(element.ty.clone()).or_default() += 1;
        }
        for attr in &element.attrs {
            if attr.name.to_lowercase().contains("flex") {
                *flex_attrs.entry(attr.name.clone()).or_default() += 1;
            }
        }
    }
    if !flex_types.is_empty() || !flex_attrs.is_empty() {
        document["flex_mentions"] = json!({
            "element_types": flex_types,
            "attribute_names": flex_attrs,
        });
    }

    document["differential"] = differential(file);
    document
}

// ----------------------------------------------------------------
// Tool
// ----------------------------------------------------------------

fn load_subject(
    config: &Config,
    args: &Value,
) -> Result<(PathBuf, fathom_core::evidence::Subject)> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if path.extension().and_then(|ext| ext.to_str()) != Some("dmx") {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "DMX tools expect a .dmx target",
        ));
    }
    let subject = subject_for_file_with_bound(&path, DMX_TARGET_BYTES_MAX)?;
    Ok((path, subject))
}

/// Census one DMX file: header and encoding facts, the full
/// element/attribute census, reference accounting, and the
/// model / animation / session sections for the Source 1
/// vocabulary — including the combination-operator flex
/// accounting the SMD/VTA route only approximates.
pub fn inspect_dmx_file(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let (path, subject) = load_subject(config, args)?;
    let sha256 = subject.sha256.clone();
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read dmx: {error}"),
        )
    })?;
    let file = parse_dmx(&bytes)?;
    let mut document = census(&file);
    document["target_sha256"] = json!(sha256);
    document["bytes"] = json!(subject.size_bytes);

    let mut evidence = Evidence::new("inspect_dmx_file", "source_dmx");
    evidence.subject = Some(subject);
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "dmx_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut finding = document.clone();
    finding["export_digest"] = json!(digest);
    evidence.add_finding(Finding::new("dmx_census", Confidence::Observed, finding));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    if file.format != "sfm_session"
        && file.elements.iter().all(|el| {
            !matches!(
                el.ty.as_str(),
                "DmeModel" | "DmeChannelsClip" | "DmeFilmClip" | "DmeAnimationSet"
            )
        })
    {
        evidence.add_unknown(
            "semantic sections",
            "no Source 1 model, clip, or session vocabulary was recognised in this \
             file; the generic element/attribute census above is the complete reading"
                .to_string(),
        );
    }
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// Tests
// ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_layout_matches_the_spec_example() {
        // The source2.wiki worked example: these bytes in a
        // CS2 .vmap are the GUID c73e29a3-b55d-40db-afdc-
        // 61203fabce54.
        let bytes: [u8; 16] = [
            0xA3, 0x29, 0x3E, 0xC7, 0x5D, 0xB5, 0xDB, 0x40, 0xAF, 0xDC, 0x61, 0x20, 0x3F, 0xAB,
            0xCE, 0x54,
        ];
        assert_eq!(guid_text(&bytes), "c73e29a3-b55d-40db-afdc-61203fabce54");
    }

    #[test]
    fn header_variants_parse_and_refuse() {
        let header =
            parse_header(b"<!-- dmx encoding binary 5 format model 18 -->\n\0rest").unwrap();
        assert_eq!(header.encoding, "binary");
        assert_eq!(header.encoding_version, 5);
        assert_eq!(header.format, "model");
        assert_eq!(header.format_version, 18);
        let header =
            parse_header(b"<!-- dmx encoding keyvalues2 1 format model 1 -->\nrest").unwrap();
        assert_eq!(header.encoding, "keyvalues2");
        let error =
            parse_header(b"<!-- dmx encoding binary 7 format model 18 -->\n\0").unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        let error = parse_header(b"not a dmx file at all").unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
    }

    const TEXT_MODEL: &str = "<!-- dmx encoding keyvalues2 1 format model 1 -->\n\
\"DmeModel\"\n\
{\n\
\t\"id\" \"elementid\" \"11111111-1111-1111-1111-111111111111\"\n\
\t\"name\" \"string\" \"fixture_model\"\n\
\t\"combinationOperator\" \"DmeCombinationOperator\"\n\
\t{\n\
\t\t\"id\" \"elementid\" \"22222222-2222-2222-2222-222222222222\"\n\
\t\t\"name\" \"string\" \"combinationOperator\"\n\
\t\t\"controls\" \"element_array\"\n\
\t\t[\n\
\t\t\t\"DmeCombinationInputControl\"\n\
\t\t\t{\n\
\t\t\t\t\"id\" \"elementid\" \"33333333-3333-3333-3333-333333333333\"\n\
\t\t\t\t\"name\" \"string\" \"CloseLid\"\n\
\t\t\t\t\"rawControlNames\" \"string_array\" [ \"CloseLidLo\", \"CloseLidUp\" ]\n\
\t\t\t\t\"stereo\" \"bool\" \"1\"\n\
\t\t\t\t\"eyelid\" \"bool\" \"1\"\n\
\t\t\t\t\"wrinkleScales\" \"float_array\" [ \"0\", \"0\" ]\n\
\t\t\t}\n\
\t\t]\n\
\t\t\"dominators\" \"element_array\" [ ]\n\
\t\t\"targets\" \"element_array\" [ \"element\" \"33333333-3333-3333-3333-333333333333\" ]\n\
\t}\n\
\t\"missing\" \"element\" \"99999999-9999-9999-9999-999999999999\"\n\
\t\"nothing\" \"element\" \"\"\n\
}\n";

    #[test]
    fn text_model_census_counts_the_combination_system() {
        let file = parse_dmx(TEXT_MODEL.as_bytes()).unwrap();
        assert_eq!(file.elements.len(), 3);
        let document = census(&file);
        assert_eq!(document["elements"]["count"], 3);
        assert_eq!(document["references"]["resolved"], 3);
        assert_eq!(document["references"]["stub"], 1);
        assert_eq!(document["references"]["null"], 1);
        let combination = &document["model"]["combination"];
        assert_eq!(combination["control_count"], 1);
        assert_eq!(combination["raw_control_count"], 2);
        let control = &combination["operators"][0]["controls"][0];
        assert_eq!(control["name"], "CloseLid");
        assert_eq!(control["stereo"], true);
        assert_eq!(control["eyelid"], true);
        assert_eq!(control["wrinkle_scales"], 2);
        assert_eq!(combination["operators"][0]["targets"]["count"], 1);
        // The differential labels an unresolved reference a
        // stub, agreeing with the reference accounting above.
        let rendered = differential(&file).to_string();
        assert!(
            rendered.contains("\"stub:"),
            "differential must label unresolved refs as stubs: {rendered}"
        );
    }

    /// Build a minimal binary-4 file byte by byte: one
    /// DmeModel root with an int attribute (whose type byte
    /// is `count_type`, so a test can make it lie) and a
    /// reference to a second element.
    fn binary_fixture(version: u32, count_type: u8) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(
            format!("<!-- dmx encoding binary {version} format model 18 -->\n").as_bytes(),
        );
        out.push(0);
        // String table: index 0 "DmeModel", 1 "root", 2
        // "child", 3 "count", 4 "link", 5 "DmeDag".
        let strings = ["DmeModel", "root", "child", "count", "link", "DmeDag"];
        out.extend_from_slice(&(strings.len() as i32).to_le_bytes());
        for text in strings {
            out.extend_from_slice(text.as_bytes());
            out.push(0);
        }
        // Element index: two elements.
        out.extend_from_slice(&2i32.to_le_bytes());
        for (ty, name, seed) in [(0i16, 1i16, 0x11u8), (5, 2, 0x22)] {
            out.extend_from_slice(&ty.to_le_bytes());
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&[seed; 16]);
        }
        // Body of element 0: "count" int 7, "link" element 1.
        out.extend_from_slice(&2i32.to_le_bytes());
        out.extend_from_slice(&3i16.to_le_bytes());
        out.push(count_type);
        out.extend_from_slice(&7i32.to_le_bytes());
        out.extend_from_slice(&4i16.to_le_bytes());
        out.push(1); // element
        out.extend_from_slice(&1i32.to_le_bytes());
        // Body of element 1: no attributes.
        out.extend_from_slice(&0i32.to_le_bytes());
        out
    }

    #[test]
    fn binary_4_fixture_parses() {
        // Version 4: i32 string count, i16 refs, names and
        // string values through the table.
        let bytes = binary_fixture(4, 2);
        let file = parse_dmx(&bytes).unwrap();
        assert_eq!(file.elements.len(), 2);
        assert_eq!(file.elements[0].ty, "DmeModel");
        assert_eq!(file.elements[0].name, "root");
        assert_eq!(file.elements[1].ty, "DmeDag");
        let document = census(&file);
        assert_eq!(document["references"]["resolved"], 1);
        assert_eq!(document["elements"]["attribute_types"]["int"], 1);
    }

    #[test]
    fn truncated_binary_is_refused_as_truncated() {
        let mut bytes = binary_fixture(4, 2);
        bytes.truncate(bytes.len() - 3);
        let error = parse_dmx(&bytes).unwrap_err();
        assert_eq!(error.code, ErrorCode::Truncated);
    }

    #[test]
    fn bad_type_id_is_refused_by_name() {
        // Type id 99 does not exist in any DMX version.
        let bytes = binary_fixture(4, 99);
        let error = parse_dmx(&bytes).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(error.message.contains("99"));
    }

    #[test]
    fn census_is_deterministic() {
        let file = parse_dmx(TEXT_MODEL.as_bytes()).unwrap();
        let first = serde_json::to_string(&census(&file)).unwrap();
        let second = serde_json::to_string(&census(&file)).unwrap();
        assert_eq!(first, second);
    }
}
