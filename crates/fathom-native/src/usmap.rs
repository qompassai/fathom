//! Unreal `.usmap` schema parsing and unversioned-stream
//! decoding (zen-schema/1).
//!
//! A `.usmap` is the engine's serialized reflection schema:
//! a name table, enum tables and struct definitions (property
//! slots with recursive types). Zen (IoStore) export payloads
//! in the corpus are unversioned property streams — values in
//! flattened-slot order under an `FUnversionedHeader` fragment
//! list — so decoding them needs this external schema. Layout
//! and reader semantics are the clean-room format facts
//! re-derived from the corpus and cross-checked against
//! CUE4Parse (Apache-2.0, reference only, never copied).
//!
//! Two empirical corrections to the textbook readers were
//! proven on the corpus control file (TSYOFT
//! `jyo_not_sk2t_Skeleton.uasset`, 122/122 exports decoded):
//! an `ObjectProperty`-family value is a 4-byte
//! `FPackageIndex`, not the 8-byte package-object index used
//! by the export map; and a `BoolProperty` value (and an
//! `OptionalProperty` presence flag) is a single byte, not a
//! 4-byte flag word. Both were proven by exact byte-total
//! landings on neighbouring values (an `AnimSlotGroup` after
//! a 120-element socket array; a 212-entry curve-metadata map
//! whose entries are perfectly periodic only at the 1-byte
//! width).
//!
//! Fail-closed throughout: a schema that does not parse is
//! refused whole, never partially applied; a payload that
//! disagrees with the schema is a named `schema_mismatch`
//! refusal, never a partial decode.
//!
//! A second family of structs serialises natively (the
//! engine's `WithSerializer` binary form) even as a slot
//! inside an unversioned stream; the walker decodes those
//! from the native table in `read_struct`. The MovieScene
//! members (`FrameNumber`, `MovieSceneFrameRange`, and the
//! float/double channel structs) were fitted byte-exactly
//! against the ikisaw corpus (lane record
//! fathom-native-struct-20261219): each native reader
//! validates its own framing (element sizes, paired counts,
//! enum ranges) and refuses by name when the bytes disagree,
//! so a native decode can never emit a partial value.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde_json::{Value, json};

/// Cap on the decompressed schema body (bounded work).
const SCHEMA_BODY_BYTES_MAX: usize = 512 * 1024 * 1024;
/// Cap on the schema name table.
const SCHEMA_NAMES_MAX: u32 = 4_194_304;
/// Cap on the schema enum table.
const SCHEMA_ENUMS_MAX: u32 = 1_048_576;
/// Cap on the schema struct table.
const SCHEMA_STRUCTS_MAX: u32 = 1_048_576;
/// Cap on custom-version entries in the versioning block.
const SCHEMA_CUSTOM_VERSIONS_MAX: i32 = 100_000;
/// Cap on recursive property-type nesting in the schema.
const SCHEMA_TYPE_DEPTH_MAX: u32 = 16;
/// Cap on walker recursion (nested structs / collections).
const WALK_DEPTH_MAX: u32 = 16;
/// Cap on one collection's element count in a payload.
const WALK_ELEMENTS_MAX: i32 = 1_000_000;
/// Cap on header fragments in one unversioned stream.
const WALK_FRAGMENTS_MAX: usize = 4096;

/// One named schema refusal. Parse failures refuse the whole
/// schema; walk failures are classified `schema_mismatch` by
/// the caller.
#[derive(Debug)]
pub struct SchemaError(pub String);

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SchemaError {}

type SResult<T> = Result<T, SchemaError>;

fn serr(message: impl Into<String>) -> SchemaError {
    SchemaError(message.into())
}

/// A bounded little-endian reader; every read is checked.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, pos: 0 }
    }

    fn take(&mut self, count: usize) -> SResult<&'a [u8]> {
        let end = self.pos.checked_add(count).ok_or_else(|| {
            serr(format!(
                "read of {count} bytes at offset {} overruns the input",
                self.pos
            ))
        })?;
        let slice = self.bytes.get(self.pos..end).ok_or_else(|| {
            serr(format!(
                "read of {count} bytes at offset {} overruns the input ({} bytes)",
                self.pos,
                self.bytes.len()
            ))
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> SResult<u8> {
        Ok(self.take(1)?[0])
    }

    fn i8(&mut self) -> SResult<i8> {
        Ok(self.take(1)?[0] as i8)
    }

    fn u16(&mut self) -> SResult<u16> {
        Ok(u16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| serr("short u16 read"))?,
        ))
    }

    fn i16(&mut self) -> SResult<i16> {
        Ok(i16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| serr("short i16 read"))?,
        ))
    }

    fn u32(&mut self) -> SResult<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| serr("short u32 read"))?,
        ))
    }

    fn i32(&mut self) -> SResult<i32> {
        Ok(i32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| serr("short i32 read"))?,
        ))
    }

    fn u64(&mut self) -> SResult<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| serr("short u64 read"))?,
        ))
    }

    fn i64(&mut self) -> SResult<i64> {
        Ok(i64::from_le_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| serr("short i64 read"))?,
        ))
    }

    fn f32(&mut self) -> SResult<f32> {
        Ok(f32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| serr("short f32 read"))?,
        ))
    }

    fn f64(&mut self) -> SResult<f64> {
        Ok(f64::from_le_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| serr("short f64 read"))?,
        ))
    }

    /// The unconsumed tail of the buffer.
    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }

    /// UE `FString`: i32 length (negative = UTF-16LE units),
    /// the stored bytes include a trailing null, which is
    /// dropped. Mirrors the proven reader exactly.
    fn fstring(&mut self) -> SResult<String> {
        Ok(self.fstring_raw()?.text)
    }

    /// Read an `FString` keeping the stored form (length
    /// word + raw bytes) beside the lossy text rendering, so
    /// a decoded value can be re-serialised byte-exactly.
    fn fstring_raw(&mut self) -> SResult<WalkFString> {
        let count = self.i32()?;
        if count == 0 {
            return Ok(WalkFString {
                count,
                raw: Vec::new(),
                text: String::new(),
            });
        }
        if count < 0 {
            let units = count.unsigned_abs() as usize;
            let raw = self.take(
                units
                    .checked_mul(2)
                    .ok_or_else(|| serr("fstring length overflow"))?,
            )?;
            let body = raw.get(..raw.len().saturating_sub(2)).unwrap_or(&[]);
            let wide: Vec<u16> = body
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            return Ok(WalkFString {
                count,
                raw: raw.to_vec(),
                text: String::from_utf16_lossy(&wide),
            });
        }
        let raw = self.take(count as usize)?;
        let body = raw.get(..raw.len().saturating_sub(1)).unwrap_or(&[]);
        Ok(WalkFString {
            count,
            raw: raw.to_vec(),
            text: String::from_utf8_lossy(body).into_owned(),
        })
    }
}

/// One recursive property type from the schema.
#[derive(Clone, Debug, PartialEq)]
pub enum PropType {
    Byte,
    Bool,
    Int,
    Float,
    Object,
    Name,
    Delegate,
    Double,
    Array(Box<PropType>),
    Struct(String),
    Str,
    Text,
    Interface,
    MulticastDelegate,
    WeakObject,
    LazyObject,
    AssetObject,
    SoftObject,
    UInt64,
    UInt32,
    UInt16,
    Int64,
    Int16,
    Int8,
    Map(Box<PropType>, Box<PropType>),
    Set(Box<PropType>),
    Enum {
        inner: Box<PropType>,
        enum_name: Option<String>,
    },
    FieldPath,
    Optional(Box<PropType>),
    Utf8Str,
    AnsiStr,
    Class,
    MulticastInlineDelegate,
    SoftClass,
    VerseString,
    VerseDynamic,
    VerseFunction,
    Unknown(u8),
}

impl PropType {
    /// A readable rendering of the type, for schema queries:
    /// leaf types by their engine names, containers composed
    /// (`Array<...>`, `Map<... , ...>`, `Enum<E> of ...`).
    pub fn describe(&self) -> String {
        match self {
            PropType::Byte => "ByteProperty".to_string(),
            PropType::Bool => "BoolProperty".to_string(),
            PropType::Int => "IntProperty".to_string(),
            PropType::Int8 => "Int8Property".to_string(),
            PropType::Int16 => "Int16Property".to_string(),
            PropType::Int64 => "Int64Property".to_string(),
            PropType::UInt16 => "UInt16Property".to_string(),
            PropType::UInt32 => "UInt32Property".to_string(),
            PropType::UInt64 => "UInt64Property".to_string(),
            PropType::Float => "FloatProperty".to_string(),
            PropType::Double => "DoubleProperty".to_string(),
            PropType::Name => "NameProperty".to_string(),
            PropType::Object => "ObjectProperty".to_string(),
            PropType::Class => "ClassProperty".to_string(),
            PropType::WeakObject => "WeakObjectProperty".to_string(),
            PropType::LazyObject => "LazyObjectProperty".to_string(),
            PropType::Interface => "InterfaceProperty".to_string(),
            PropType::AssetObject => "AssetObjectProperty".to_string(),
            PropType::SoftObject => "SoftObjectProperty".to_string(),
            PropType::SoftClass => "SoftClassProperty".to_string(),
            PropType::Str => "StrProperty".to_string(),
            PropType::Utf8Str => "Utf8StrProperty".to_string(),
            PropType::AnsiStr => "AnsiStrProperty".to_string(),
            PropType::Text => "TextProperty".to_string(),
            PropType::Delegate => "DelegateProperty".to_string(),
            PropType::MulticastDelegate => "MulticastDelegateProperty".to_string(),
            PropType::MulticastInlineDelegate => "MulticastInlineDelegateProperty".to_string(),
            PropType::FieldPath => "FieldPathProperty".to_string(),
            PropType::VerseString => "VerseStringProperty".to_string(),
            PropType::VerseDynamic => "VerseDynamicProperty".to_string(),
            PropType::VerseFunction => "VerseFunctionProperty".to_string(),
            PropType::Array(inner) => format!("ArrayProperty<{}>", inner.describe()),
            PropType::Set(inner) => format!("SetProperty<{}>", inner.describe()),
            PropType::Map(key, value) => {
                format!("MapProperty<{}, {}>", key.describe(), value.describe())
            }
            PropType::Optional(inner) => format!("OptionalProperty<{}>", inner.describe()),
            PropType::Struct(name) => format!("StructProperty<{name}>"),
            PropType::Enum { inner, enum_name } => match enum_name {
                Some(name) => format!("EnumProperty<{name}> of {}", inner.describe()),
                None => format!("EnumProperty of {}", inner.describe()),
            },
            PropType::Unknown(tag) => format!("UnknownProperty({tag})"),
        }
    }
}

/// One serialized property slot definition.
#[derive(Clone, Debug)]
pub struct PropDef {
    /// Property name from the schema name table.
    pub name: String,
    /// Recursive property type.
    pub ty: PropType,
}

/// One struct definition: own slots keyed by slot index
/// (array-dimension elements already expanded), plus the
/// declared own-property count and the super struct name.
#[derive(Clone, Debug)]
pub struct StructDef {
    /// Super struct name, when declared.
    pub super_name: Option<String>,
    /// Declared count of own property slots (flattened own
    /// section length; gaps are non-serialized slots).
    pub prop_count: u16,
    /// Serialized slots by index.
    pub props: BTreeMap<u16, PropDef>,
}

/// A parsed `.usmap` schema.
#[derive(Debug)]
pub struct UsmapSchema {
    /// Schema format version byte (0..=5).
    pub version: u8,
    /// Engine version from the versioning block, when the
    /// schema carries one (version >= 5 with versioning).
    pub engine_version: Option<String>,
    /// Schema name table (enum/struct/property names resolve
    /// through it at parse time).
    pub names: Vec<String>,
    /// Enum tables: enum name -> (value -> member name).
    pub enums: BTreeMap<String, BTreeMap<u64, String>>,
    /// Struct definitions by name.
    pub structs: BTreeMap<String, StructDef>,
}

impl UsmapSchema {
    /// Whether the schema defines this struct/class name.
    pub fn has_struct(&self, name: &str) -> bool {
        self.structs.contains_key(name)
    }

    /// Struct names, for candidate matching by callers.
    pub fn struct_names(&self) -> impl Iterator<Item = &str> {
        self.structs.keys().map(String::as_str)
    }
}

/// Resolve a name-table index; -1 is the null name.
fn schema_name(names: &[String], index: i32) -> SResult<Option<String>> {
    if index == -1 {
        return Ok(None);
    }
    let at = usize::try_from(index).map_err(|_| serr(format!("name index {index} is negative")))?;
    names
        .get(at)
        .cloned()
        .map(Some)
        .ok_or_else(|| serr(format!("name index {index} out of range")))
}

/// Parse one recursive property type.
fn parse_prop_type(reader: &mut Reader<'_>, names: &[String], depth: u32) -> SResult<PropType> {
    if depth > SCHEMA_TYPE_DEPTH_MAX {
        return Err(serr("property type nesting exceeds the depth cap"));
    }
    let tag = reader.u8()?;
    let ty = match tag {
        0 => PropType::Byte,
        1 => PropType::Bool,
        2 => PropType::Int,
        3 => PropType::Float,
        4 => PropType::Object,
        5 => PropType::Name,
        6 => PropType::Delegate,
        7 => PropType::Double,
        8 => PropType::Array(Box::new(parse_prop_type(reader, names, depth + 1)?)),
        9 => PropType::Struct(
            schema_name(names, reader.i32()?)?
                .ok_or_else(|| serr("struct property with a null struct name"))?,
        ),
        10 => PropType::Str,
        11 => PropType::Text,
        12 => PropType::Interface,
        13 => PropType::MulticastDelegate,
        14 => PropType::WeakObject,
        15 => PropType::LazyObject,
        16 => PropType::AssetObject,
        17 => PropType::SoftObject,
        18 => PropType::UInt64,
        19 => PropType::UInt32,
        20 => PropType::UInt16,
        21 => PropType::Int64,
        22 => PropType::Int16,
        23 => PropType::Int8,
        24 => PropType::Map(
            Box::new(parse_prop_type(reader, names, depth + 1)?),
            Box::new(parse_prop_type(reader, names, depth + 1)?),
        ),
        25 => PropType::Set(Box::new(parse_prop_type(reader, names, depth + 1)?)),
        26 => PropType::Enum {
            inner: Box::new(parse_prop_type(reader, names, depth + 1)?),
            enum_name: schema_name(names, reader.i32()?)?,
        },
        27 => PropType::FieldPath,
        28 => PropType::Optional(Box::new(parse_prop_type(reader, names, depth + 1)?)),
        29 => PropType::Utf8Str,
        30 => PropType::AnsiStr,
        31 => PropType::Class,
        32 => PropType::MulticastInlineDelegate,
        33 => PropType::SoftClass,
        34 => PropType::VerseString,
        35 => PropType::VerseDynamic,
        36 => PropType::VerseFunction,
        other => PropType::Unknown(other),
    };
    Ok(ty)
}

/// Read the versioning block (present when version >= 1 and
/// its boolean is set). Returns the engine version string
/// when the schema carries one (version >= 5 only).
fn parse_versioning(reader: &mut Reader<'_>, version: u8) -> SResult<Option<String>> {
    if version == 0 {
        return Ok(None);
    }
    let has_versioning = reader.i32()? != 0;
    if !has_versioning {
        return Ok(None);
    }
    let mut engine_version = None;
    if version >= 5 {
        let major = reader.u16()?;
        let minor = reader.u16()?;
        let patch = reader.u16()?;
        let changelist = reader.u32()?;
        let branch = reader.fstring()?;
        engine_version = Some(format!("{major}.{minor}.{patch} cl{changelist} {branch}"));
    }
    // Package file version pair.
    reader.i32()?;
    reader.i32()?;
    let custom_count = reader.i32()?;
    if !(0..=SCHEMA_CUSTOM_VERSIONS_MAX).contains(&custom_count) {
        return Err(serr(format!(
            "custom version count {custom_count} out of bounds"
        )));
    }
    for _ in 0..custom_count {
        reader.take(16)?;
        reader.i32()?;
    }
    // NetCL.
    reader.u32()?;
    Ok(engine_version)
}

/// Decompress the schema body per its compression byte.
fn decompress_body(
    compression: u8,
    compressed: &[u8],
    decompressed_size: usize,
) -> SResult<Vec<u8>> {
    if decompressed_size > SCHEMA_BODY_BYTES_MAX {
        return Err(serr(format!(
            "decompressed size {decompressed_size} exceeds the {SCHEMA_BODY_BYTES_MAX}-byte cap"
        )));
    }
    let body = match compression {
        0 => {
            if compressed.len() != decompressed_size {
                return Err(serr(format!(
                    "uncompressed body is {} bytes, header declares {decompressed_size}",
                    compressed.len()
                )));
            }
            compressed.to_vec()
        }
        1 => {
            return Err(serr("oodle-compressed .usmap schemas are not supported"));
        }
        2 => {
            let mut out = Vec::with_capacity(decompressed_size);
            let mut decoder = brotli::Decompressor::new(compressed, 8192);
            use std::io::Read as _;
            let mut buf = [0u8; 8192];
            loop {
                match decoder.read(&mut buf) {
                    Ok(0) => break,
                    Ok(read) => {
                        out.extend_from_slice(&buf[..read]);
                        if out.len() > SCHEMA_BODY_BYTES_MAX {
                            return Err(serr("brotli body exceeds the size cap"));
                        }
                    }
                    Err(error) => {
                        return Err(serr(format!("brotli decompression failed: {error}")));
                    }
                }
            }
            out
        }
        3 => zstd::bulk::decompress(compressed, decompressed_size)
            .map_err(|error| serr(format!("zstd decompression failed: {error}")))?,
        other => {
            return Err(serr(format!("unknown .usmap compression method {other}")));
        }
    };
    if body.len() != decompressed_size {
        return Err(serr(format!(
            "decompressed body is {} bytes, header declares {decompressed_size}",
            body.len()
        )));
    }
    Ok(body)
}

/// Parse the name table from the schema body.
fn parse_names(reader: &mut Reader<'_>, version: u8) -> SResult<Vec<String>> {
    let count = reader.u32()?;
    if count > SCHEMA_NAMES_MAX {
        return Err(serr(format!("name count {count} exceeds the cap")));
    }
    let mut names = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let len = if version >= 2 {
            reader.u16()? as usize
        } else {
            reader.u8()? as usize
        };
        let raw = reader.take(len)?;
        names.push(String::from_utf8_lossy(raw).into_owned());
    }
    Ok(names)
}

/// Parse the enum tables from the schema body.
fn parse_enums(
    reader: &mut Reader<'_>,
    version: u8,
    names: &[String],
) -> SResult<BTreeMap<String, BTreeMap<u64, String>>> {
    let count = reader.u32()?;
    if count > SCHEMA_ENUMS_MAX {
        return Err(serr(format!("enum count {count} exceeds the cap")));
    }
    let mut enums: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
    for _ in 0..count {
        let enum_name = schema_name(names, reader.i32()?)?;
        let entry_count = if version >= 3 {
            reader.u16()?
        } else {
            u16::from(reader.u8()?)
        };
        let mut entries: BTreeMap<u64, String> = BTreeMap::new();
        for position in 0..entry_count {
            let (value, member) = if version >= 4 {
                let value = reader.u64()?;
                let member = schema_name(names, reader.i32()?)?;
                (value, member)
            } else {
                let member = schema_name(names, reader.i32()?)?;
                (u64::from(position), member)
            };
            if let Some(member) = member {
                entries.insert(value, member);
            }
        }
        if let Some(enum_name) = enum_name {
            enums.insert(enum_name, entries);
        }
    }
    Ok(enums)
}

/// Parse the struct table from the schema body.
fn parse_structs(
    reader: &mut Reader<'_>,
    names: &[String],
) -> SResult<BTreeMap<String, StructDef>> {
    let count = reader.u32()?;
    if count > SCHEMA_STRUCTS_MAX {
        return Err(serr(format!("struct count {count} exceeds the cap")));
    }
    let mut structs: BTreeMap<String, StructDef> = BTreeMap::new();
    for _ in 0..count {
        let name =
            schema_name(names, reader.i32()?)?.ok_or_else(|| serr("struct with a null name"))?;
        let super_name = schema_name(names, reader.i32()?)?;
        let prop_count = reader.u16()?;
        let serialized_count = reader.u16()?;
        let mut props: BTreeMap<u16, PropDef> = BTreeMap::new();
        for _ in 0..serialized_count {
            let slot = reader.u16()?;
            let array_dim = reader.u8()?;
            let prop_name = schema_name(names, reader.i32()?)?
                .ok_or_else(|| serr("property with a null name"))?;
            let ty = parse_prop_type(reader, names, 0)?;
            for element in 0..array_dim {
                let at = slot
                    .checked_add(u16::from(element))
                    .ok_or_else(|| serr("array-dimension slot overflow"))?;
                props.insert(
                    at,
                    PropDef {
                        name: prop_name.clone(),
                        ty: ty.clone(),
                    },
                );
            }
        }
        structs.insert(
            name,
            StructDef {
                super_name,
                prop_count,
                props,
            },
        );
    }
    Ok(structs)
}

/// Parse a complete `.usmap` schema. Any inconsistency
/// refuses the whole schema; nothing is partially applied.
pub fn parse_usmap(bytes: &[u8]) -> SResult<UsmapSchema> {
    let mut reader = Reader::new(bytes);
    let magic = reader.u16()?;
    if magic != 0x30C4 {
        return Err(serr(format!(
            "bad .usmap magic {magic:#06x} (expected 0x30c4)"
        )));
    }
    let version = reader.u8()?;
    if version > 5 {
        return Err(serr(format!("unsupported .usmap version {version}")));
    }
    let engine_version = parse_versioning(&mut reader, version)?;
    let compression = reader.u8()?;
    let compressed_size = reader.u32()? as usize;
    let decompressed_size = reader.u32()? as usize;
    let compressed = reader.take(compressed_size)?;
    let body = decompress_body(compression, compressed, decompressed_size)?;
    let mut body_reader = Reader::new(&body);
    let names = parse_names(&mut body_reader, version)?;
    let enums = parse_enums(&mut body_reader, version, &names)?;
    let structs = parse_structs(&mut body_reader, &names)?;
    Ok(UsmapSchema {
        version,
        engine_version,
        names,
        enums,
        structs,
    })
}

/// Serialize a schema as a version-4 `.usmap` (uncompressed
/// body, no versioning block). Version 4 is the oldest form
/// that stores explicit enum values; version 0 assigns enum
/// values positionally and would silently corrupt sparse or
/// flag enums. The name table is rebuilt from the schema's
/// own names plus every name its enums, structs and property
/// types reference, in sorted order, so the output is
/// deterministic for a given schema. A schema that does not
/// fit the format (a name over the u16 length bound, a
/// struct over the u16 slot bound, a type nested past the
/// depth cap) is refused whole.
pub fn serialize_usmap(schema: &UsmapSchema) -> SResult<Vec<u8>> {
    fn collect_type_names(ty: &PropType, names: &mut std::collections::BTreeSet<String>) {
        match ty {
            PropType::Struct(name) => {
                names.insert(name.clone());
            }
            PropType::Array(inner) | PropType::Set(inner) | PropType::Optional(inner) => {
                collect_type_names(inner, names);
            }
            PropType::Map(key, value) => {
                collect_type_names(key, names);
                collect_type_names(value, names);
            }
            PropType::Enum { inner, enum_name } => {
                collect_type_names(inner, names);
                if let Some(name) = enum_name {
                    names.insert(name.clone());
                }
            }
            _ => {}
        }
    }

    let mut name_set: std::collections::BTreeSet<String> = schema.names.iter().cloned().collect();
    for (enum_name, members) in &schema.enums {
        name_set.insert(enum_name.clone());
        for member in members.values() {
            name_set.insert(member.clone());
        }
    }
    for (struct_name, def) in &schema.structs {
        name_set.insert(struct_name.clone());
        if let Some(super_name) = &def.super_name {
            name_set.insert(super_name.clone());
        }
        for prop in def.props.values() {
            name_set.insert(prop.name.clone());
            collect_type_names(&prop.ty, &mut name_set);
        }
    }
    if name_set.len() > SCHEMA_NAMES_MAX as usize {
        return Err(serr(format!(
            "schema name count {} exceeds the cap",
            name_set.len()
        )));
    }
    let names: Vec<String> = name_set.into_iter().collect();
    let name_index = |name: &str| -> SResult<i32> {
        names
            .binary_search_by(|probe| probe.as_str().cmp(name))
            .map(|at| i32::try_from(at).map_err(|_| serr("name index overflows i32")))
            .map_err(|_| serr(format!("name {name} missing from the rebuilt name table")))?
    };

    fn write_type(ty: &PropType, names: &[String], depth: u32, out: &mut Vec<u8>) -> SResult<()> {
        if depth > SCHEMA_TYPE_DEPTH_MAX {
            return Err(serr("property type nesting exceeds the depth cap"));
        }
        let idx = |name: &str| -> SResult<i32> {
            names
                .binary_search_by(|probe| probe.as_str().cmp(name))
                .map(|at| i32::try_from(at).map_err(|_| serr("name index overflows i32")))
                .map_err(|_| serr(format!("name {name} missing from the rebuilt name table")))?
        };
        let tag: u8 = match ty {
            PropType::Byte => 0,
            PropType::Bool => 1,
            PropType::Int => 2,
            PropType::Float => 3,
            PropType::Object => 4,
            PropType::Name => 5,
            PropType::Delegate => 6,
            PropType::Double => 7,
            PropType::Array(inner) => {
                out.push(8);
                return write_type(inner, names, depth + 1, out);
            }
            PropType::Struct(name) => {
                out.push(9);
                out.extend_from_slice(&idx(name)?.to_le_bytes());
                return Ok(());
            }
            PropType::Str => 10,
            PropType::Text => 11,
            PropType::Interface => 12,
            PropType::MulticastDelegate => 13,
            PropType::WeakObject => 14,
            PropType::LazyObject => 15,
            PropType::AssetObject => 16,
            PropType::SoftObject => 17,
            PropType::UInt64 => 18,
            PropType::UInt32 => 19,
            PropType::UInt16 => 20,
            PropType::Int64 => 21,
            PropType::Int16 => 22,
            PropType::Int8 => 23,
            PropType::Map(key, value) => {
                out.push(24);
                write_type(key, names, depth + 1, out)?;
                return write_type(value, names, depth + 1, out);
            }
            PropType::Set(inner) => {
                out.push(25);
                return write_type(inner, names, depth + 1, out);
            }
            PropType::Enum { inner, enum_name } => {
                out.push(26);
                write_type(inner, names, depth + 1, out)?;
                let at = match enum_name {
                    Some(name) => idx(name)?,
                    None => -1,
                };
                out.extend_from_slice(&at.to_le_bytes());
                return Ok(());
            }
            PropType::FieldPath => 27,
            PropType::Optional(inner) => {
                out.push(28);
                return write_type(inner, names, depth + 1, out);
            }
            PropType::Utf8Str => 29,
            PropType::AnsiStr => 30,
            PropType::Class => 31,
            PropType::MulticastInlineDelegate => 32,
            PropType::SoftClass => 33,
            PropType::VerseString => 34,
            PropType::VerseDynamic => 35,
            PropType::VerseFunction => 36,
            PropType::Unknown(tag) => *tag,
        };
        out.push(tag);
        Ok(())
    }

    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&(names.len() as u32).to_le_bytes());
    for name in &names {
        let raw = name.as_bytes();
        let len = u16::try_from(raw.len())
            .map_err(|_| serr(format!("name {name} exceeds the u16 length bound")))?;
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(raw);
    }
    let enum_count =
        u32::try_from(schema.enums.len()).map_err(|_| serr("enum count overflows u32"))?;
    body.extend_from_slice(&enum_count.to_le_bytes());
    for (enum_name, members) in &schema.enums {
        body.extend_from_slice(&name_index(enum_name)?.to_le_bytes());
        let count = u16::try_from(members.len())
            .map_err(|_| serr(format!("enum {enum_name} exceeds the u16 member bound")))?;
        body.extend_from_slice(&count.to_le_bytes());
        for (value, member) in members {
            body.extend_from_slice(&value.to_le_bytes());
            body.extend_from_slice(&name_index(member)?.to_le_bytes());
        }
    }
    let struct_count =
        u32::try_from(schema.structs.len()).map_err(|_| serr("struct count overflows u32"))?;
    body.extend_from_slice(&struct_count.to_le_bytes());
    for (struct_name, def) in &schema.structs {
        body.extend_from_slice(&name_index(struct_name)?.to_le_bytes());
        let super_at = match &def.super_name {
            Some(super_name) => name_index(super_name)?,
            None => -1,
        };
        body.extend_from_slice(&super_at.to_le_bytes());
        body.extend_from_slice(&def.prop_count.to_le_bytes());
        // Group maximal runs of consecutive slots carrying
        // the same (name, type) into one serialized entry
        // with an array dimension — the exact inverse of
        // the parser's expansion.
        let mut entries: Vec<(u16, u16, &PropDef)> = Vec::new();
        for (slot, prop) in &def.props {
            match entries.last_mut() {
                Some((start, dim, last))
                    if last.name == prop.name
                        && last.ty == prop.ty
                        && *dim < 255
                        && start.saturating_add(*dim) == *slot =>
                {
                    *dim += 1;
                }
                _ => entries.push((*slot, 1, prop)),
            }
        }
        let entry_count = u16::try_from(entries.len())
            .map_err(|_| serr(format!("struct {struct_name} exceeds the u16 entry bound")))?;
        body.extend_from_slice(&entry_count.to_le_bytes());
        for (slot, dim, prop) in entries {
            body.extend_from_slice(&slot.to_le_bytes());
            body.push(u8::try_from(dim).map_err(|_| serr("array dimension overflows u8"))?);
            body.extend_from_slice(&name_index(&prop.name)?.to_le_bytes());
            write_type(&prop.ty, &names, 0, &mut body)?;
        }
    }

    let body_len = u32::try_from(body.len()).map_err(|_| serr("schema body overflows u32"))?;
    let mut out: Vec<u8> = Vec::with_capacity(body.len() + 12);
    out.extend_from_slice(&0x30C4u16.to_le_bytes());
    out.push(4);
    out.extend_from_slice(&0i32.to_le_bytes());
    out.push(0);
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Flatten one struct's slot list: its own declared slots
/// (gaps as `None`) followed by the super struct's flattened
/// list, recursively, with a cycle guard. Mirrors the proven
/// flattening order exactly.
pub fn flatten(schema: &UsmapSchema, class: &str) -> SResult<Vec<Option<PropDef>>> {
    fn walk(
        schema: &UsmapSchema,
        class: &str,
        seen: &mut Vec<String>,
        out: &mut Vec<Option<PropDef>>,
    ) -> SResult<()> {
        if seen.iter().any(|name| name == class) {
            return Err(serr(format!("super chain cycle at {class}")));
        }
        let def = schema
            .structs
            .get(class)
            .ok_or_else(|| serr(format!("class {class} absent from schema")))?;
        seen.push(class.to_string());
        for slot in 0..def.prop_count {
            out.push(def.props.get(&slot).cloned());
        }
        if let Some(super_name) = &def.super_name {
            walk(schema, super_name, seen, out)?;
        }
        seen.pop();
        Ok(())
    }
    let mut out = Vec::new();
    walk(schema, class, &mut Vec::new(), &mut out)?;
    Ok(out)
}

/// JSON number for an f64, null for non-finite values.
fn fnum(value: f64) -> Value {
    serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number)
}

/// One decoded unversioned stream: its property rows and
/// the bytes left after the property stream (the class's
/// native serialization tail, counted not decoded).
#[derive(Debug)]
pub struct DecodedStream {
    /// Property rows in slot order: `{name, value}` objects;
    /// zero-valued slots carry `"zero": true` and a null value.
    pub properties: Value,
    /// Bytes after the property stream within the payload.
    pub trailing_bytes: usize,
}

/// An `FString` as stored: the length word and the raw
/// stored bytes (trailing null included), plus the decoded
/// text the readers render. The raw form is what the
/// re-serialiser writes back, so a lossy text decode can
/// never silently change the bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct WalkFString {
    /// The stored length word (negative = UTF-16LE units).
    pub count: i32,
    /// The stored bytes after the length word.
    pub raw: Vec<u8>,
    /// The decoded text (lossy, as the readers render it).
    pub text: String,
}

/// One mapped name as stored: the raw index word and the
/// number word of an `FMappedName`.
pub type WalkName = (u32, u32);

/// One property value in typed form: everything the
/// re-serialiser needs to reproduce the exact bytes the
/// walker consumed (raw name words, raw float bits, set/map
/// removed elements, native-struct fields). The JSON the
/// census emits is rendered from this tree, so the decode
/// and the re-serialisation can never drift apart.
#[derive(Clone, Debug, PartialEq)]
pub enum WalkValue {
    /// `ByteProperty` value byte.
    Byte(u8),
    /// `BoolProperty` value (stored as one byte).
    Bool(u8),
    /// `IntProperty` value.
    Int(i32),
    /// `Int8Property` value.
    Int8(i8),
    /// `Int16Property` value.
    Int16(i16),
    /// `Int64Property` value.
    Int64(i64),
    /// `UInt16Property` value.
    UInt16(u16),
    /// `UInt32Property` value.
    UInt32(u32),
    /// `UInt64Property` value.
    UInt64(u64),
    /// `FloatProperty` value (exact bits).
    Float(f32),
    /// `DoubleProperty` value (exact bits).
    Double(f64),
    /// `NameProperty` value: a mapped name.
    Name(WalkName),
    /// Object-family value: an `FPackageIndex`.
    PackageIndex(i32),
    /// `SoftObjectProperty` / `SoftClassProperty` value.
    SoftObject {
        /// Package name.
        package: WalkName,
        /// Asset name.
        asset: WalkName,
        /// Sub-path string, as stored.
        sub_path: WalkFString,
    },
    /// `StrProperty`-family value, as stored.
    Str(WalkFString),
    /// `EnumProperty` value: the inner value plus the
    /// schema enum name it renders through.
    Enum {
        /// The inner (underlying) value.
        inner: Box<WalkValue>,
        /// The enum's schema name, when the schema names one.
        enum_name: Option<String>,
    },
    /// A struct value serialised as a nested unversioned
    /// stream.
    StructStream {
        /// The struct (schema class) name.
        name: String,
        /// The nested stream.
        stream: WalkStream,
    },
    /// A struct value in the engine's native
    /// (`WithSerializer`) binary form.
    Native(WalkNative),
    /// `ArrayProperty` elements.
    Array(Vec<WalkValue>),
    /// `SetProperty` value: removed elements (serialised
    /// first) and the live elements.
    Set {
        /// Elements removed by the serialisation.
        removed: Vec<WalkValue>,
        /// The live elements.
        items: Vec<WalkValue>,
    },
    /// `MapProperty` value: removed pairs and live pairs.
    Map {
        /// Pairs removed by the serialisation.
        removed: Vec<(WalkValue, WalkValue)>,
        /// The live key/value pairs.
        pairs: Vec<(WalkValue, WalkValue)>,
    },
    /// `OptionalProperty` value: the presence byte's
    /// payload, when present.
    Optional(Option<Box<WalkValue>>),
    /// `DelegateProperty` / inline multicast delegate.
    Delegate {
        /// Owning object package index.
        package_index: i32,
        /// Delegate name.
        name: WalkName,
    },
    /// `MulticastDelegateProperty` bindings.
    MulticastDelegate(Vec<(i32, WalkName)>),
    /// `FieldPathProperty` value.
    FieldPath {
        /// The field path's mapped names.
        path: Vec<WalkName>,
        /// The owner package index.
        owner: i32,
    },
    /// `TextProperty` value.
    Text(WalkText),
}

/// One `FText` value, by history kind (the only kinds the
/// reader accepts; any other kind refuses at decode).
#[derive(Clone, Debug, PartialEq)]
pub enum WalkText {
    /// History 0: namespace / key / source strings.
    Base {
        /// The text flags byte.
        flags: u8,
        /// Namespace string, as stored.
        namespace: WalkFString,
        /// Key string, as stored.
        key: WalkFString,
        /// Source string, as stored.
        source: WalkFString,
    },
    /// History -1: no payload beyond the flags.
    None {
        /// The text flags byte.
        flags: u8,
    },
    /// History 17: a string-table id and key.
    StringTable {
        /// The text flags byte.
        flags: u8,
        /// The string table id.
        table: u64,
        /// Key string, as stored.
        key: WalkFString,
    },
}

/// A float in its stored width (channel values and
/// defaults are f32 in float channels, f64 in double ones).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WalkFloat {
    /// A 32-bit float.
    F32(f32),
    /// A 64-bit float.
    F64(f64),
}

/// One natively serialised channel key: the key value and
/// the shared tangent block, byte for byte as stored
/// (including the padding byte the JSON rendering omits).
#[derive(Clone, Debug, PartialEq)]
pub struct WalkChannelValue {
    /// The key value.
    pub value: WalkFloat,
    /// Arrive tangent.
    pub arrive: f64,
    /// Leave tangent.
    pub leave: f64,
    /// Arrive tangent weight.
    pub arrive_weight: f32,
    /// Interpolation mode byte.
    pub interp_mode: u8,
    /// Tangent mode byte.
    pub tangent_mode: u8,
    /// Tangent weight mode byte.
    pub weight_mode: u8,
    /// The stored padding byte.
    pub padding: u8,
}

/// One natively serialised (`WithSerializer`) struct value,
/// in the native table's layouts.
#[derive(Clone, Debug, PartialEq)]
pub enum WalkNative {
    /// `FrameNumber`: a bare frame value.
    FrameNumber(i32),
    /// `MovieSceneFrameRange`: (bound type byte, value)
    /// bounds, lower then upper.
    FrameRange {
        /// Lower bound.
        lower: (u8, i32),
        /// Upper bound.
        upper: (u8, i32),
    },
    /// A MovieScene float/double channel.
    Channel {
        /// Struct name (`MovieSceneFloatChannel` or
        /// `MovieSceneDoubleChannel`).
        name: String,
        /// Whether the channel is the double form.
        double: bool,
        /// Pre-infinity extrapolation byte.
        pre: u8,
        /// Post-infinity extrapolation byte.
        post: u8,
        /// Key times.
        times: Vec<i32>,
        /// Key values, paired with `times`.
        values: Vec<WalkChannelValue>,
        /// Default value.
        default: WalkFloat,
        /// Whether a default value is set.
        has_default: bool,
        /// Tick resolution numerator.
        tick_num: i32,
        /// Tick resolution denominator.
        tick_den: i32,
        /// Key handles as (handle, frame) pairs, as stored.
        handles: Vec<(i32, i32)>,
    },
    /// Fixed f64 vectors (`Vector`, `Rotator`, `Vector2D`,
    /// `Vector4`, `Quat`).
    Floats(Vec<f64>),
    /// `LinearColor`: four f32 components.
    LinearColor([f32; 4]),
    /// `Color`: four bytes.
    Color([u8; 4]),
    /// `Guid`: sixteen bytes.
    Guid([u8; 16]),
    /// `IntPoint` / `IntVector`: two or three i32s.
    Ints(Vec<i32>),
    /// `Box`: min/max f64 triples and the valid byte.
    Box {
        /// Minimum corner.
        min: [f64; 3],
        /// Maximum corner.
        max: [f64; 3],
        /// The `valid` byte, as stored.
        valid: u8,
    },
    /// `Sphere`: center and radius.
    Sphere {
        /// Center.
        center: [f64; 3],
        /// Radius.
        r: f64,
    },
    /// `Plane`: base point and w.
    Plane {
        /// Base point.
        base: [f64; 3],
        /// W component.
        w: f64,
    },
}

/// One slot of a decoded unversioned stream: a zero slot
/// (signalled through the zero mask, no bytes stored) or a
/// stored value. A zero slot's name is `None` for a schema
/// gap slot and `Some` for a declared slot.
#[derive(Clone, Debug, PartialEq)]
pub enum WalkSlot {
    /// A zero-valued slot (name when the schema declares it).
    Zero(Option<String>),
    /// A stored value slot: property name and typed value.
    Value(String, WalkValue),
}

/// One decoded unversioned property stream in typed form:
/// the fragment list exactly as the header carried it and
/// the slots in flattened order.
#[derive(Clone, Debug, PartialEq)]
pub struct WalkStream {
    /// Fragment headers as (skip, has-zero-mask, value count).
    pub fragments: Vec<(u16, bool, u16)>,
    /// Slots in flattened schema order.
    pub slots: Vec<WalkSlot>,
}

/// One stream decoded in typed form: the stream plus the
/// payload bytes after it (the class's native
/// serialization tail, carried verbatim).
#[derive(Debug)]
pub struct TypedStream {
    /// The decoded property stream.
    pub stream: WalkStream,
    /// Bytes after the property stream within the payload.
    pub trailing: Vec<u8>,
}

/// The outcome of re-serialising a decoded stream and
/// reconciling it against the original payload bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct RoundTrip {
    /// Whether the re-serialisation is byte-identical.
    pub matched: bool,
    /// Length of the re-serialised stream (property stream
    /// plus trailing bytes).
    pub encoded_bytes: usize,
    /// Offset of the first differing byte, when the two
    /// differ (or where the shorter one ends).
    pub first_divergence: Option<usize>,
}

/// The unversioned-stream walker: decodes payloads against
/// a parsed schema and a package's name map.
pub struct ZenWalker<'a> {
    schema: &'a UsmapSchema,
    names: &'a [String],
    flat_cache: HashMap<String, Vec<Option<PropDef>>>,
}

impl<'a> ZenWalker<'a> {
    /// Bind a walker to a schema and a package name map.
    pub fn new(schema: &'a UsmapSchema, names: &'a [String]) -> Self {
        ZenWalker {
            schema,
            names,
            flat_cache: HashMap::new(),
        }
    }

    /// Flattened slots for one class, cached per walker.
    fn flat(&mut self, class: &str) -> SResult<&Vec<Option<PropDef>>> {
        if !self.flat_cache.contains_key(class) {
            let flat = flatten(self.schema, class)?;
            self.flat_cache.insert(class.to_string(), flat);
        }
        Ok(self.flat_cache.get(class).map_or(&EMPTY_FLAT, |flat| flat))
    }

    /// Decode one export payload as class `class`. Any
    /// disagreement with the schema is a refusal carrying
    /// the reason; the caller classifies it `schema_mismatch`.
    pub fn decode(&mut self, payload: &[u8], class: &str) -> SResult<DecodedStream> {
        let typed = self.decode_typed(payload, class)?;
        Ok(DecodedStream {
            properties: self.render_stream(&typed.stream)?,
            trailing_bytes: typed.trailing.len(),
        })
    }

    /// Decode one export payload into typed form: the
    /// stream the re-serialiser consumes, plus the trailing
    /// bytes carried verbatim.
    pub fn decode_typed(&mut self, payload: &[u8], class: &str) -> SResult<TypedStream> {
        let mut cursor = Reader::new(payload);
        let stream = self.walk_stream(&mut cursor, class, 0)?;
        Ok(TypedStream {
            stream,
            trailing: cursor.remaining().to_vec(),
        })
    }

    /// Decode a payload, re-serialise the decoded stream,
    /// and reconcile the result against the original bytes
    /// (property stream plus trailing bytes). A decode or
    /// encode refusal is this call's refusal; a byte
    /// difference is a reported `RoundTrip`, not a refusal —
    /// the caller decides what a mismatch means.
    pub fn round_trip(
        &mut self,
        payload: &[u8],
        class: &str,
    ) -> SResult<(DecodedStream, RoundTrip)> {
        let typed = self.decode_typed(payload, class)?;
        let mut encoded = self.encode(&typed.stream, class)?;
        encoded.extend_from_slice(&typed.trailing);
        let matched = encoded == payload;
        let first_divergence = if matched {
            None
        } else {
            Some(
                encoded
                    .iter()
                    .zip(payload.iter())
                    .position(|(a, b)| a != b)
                    .unwrap_or_else(|| encoded.len().min(payload.len())),
            )
        };
        let report = RoundTrip {
            matched,
            encoded_bytes: encoded.len(),
            first_divergence,
        };
        Ok((
            DecodedStream {
                properties: self.render_stream(&typed.stream)?,
                trailing_bytes: typed.trailing.len(),
            },
            report,
        ))
    }

    /// Re-serialise one typed stream as class `class`: the
    /// fragment headers, the recomputed zero mask, and every
    /// stored value re-encoded from its typed form. The
    /// stream's slots are checked against the schema's
    /// flattened slots as they are written — a slot that
    /// disagrees with the schema refuses the encode.
    pub fn encode(&mut self, stream: &WalkStream, class: &str) -> SResult<Vec<u8>> {
        let slots = self.flat(class)?.clone();
        let mut out: Vec<u8> = Vec::new();
        // Fragment headers.
        let fragment_count = stream.fragments.len();
        for (index, (skip, has_zero, value_num)) in stream.fragments.iter().enumerate() {
            let is_last = index + 1 == fragment_count;
            let packed = u32::from(*skip)
                | u32::from(*has_zero) << 7
                | u32::from(is_last) << 8
                | u32::from(*value_num) << 9;
            let packed =
                u16::try_from(packed).map_err(|_| serr("fragment header overflows u16"))?;
            out.extend_from_slice(&packed.to_le_bytes());
        }
        // Zero mask, recomputed from the slots under the
        // fragments that carry one.
        let mut zero_bits: Vec<bool> = Vec::new();
        let mut slot_cursor = 0usize;
        for (_, has_zero, value_num) in &stream.fragments {
            for _ in 0..*value_num {
                let slot = stream
                    .slots
                    .get(slot_cursor)
                    .ok_or_else(|| serr("stream ends inside its fragment list during encode"))?;
                if *has_zero {
                    zero_bits.push(matches!(slot, WalkSlot::Zero(_)));
                }
                slot_cursor += 1;
            }
        }
        if slot_cursor != stream.slots.len() {
            return Err(serr(format!(
                "stream carries {} slots but its fragments cover {slot_cursor}",
                stream.slots.len()
            )));
        }
        if !zero_bits.is_empty() {
            let mask_bytes = if zero_bits.len() <= 8 {
                1
            } else if zero_bits.len() <= 16 {
                2
            } else {
                zero_bits.len().div_ceil(32) * 4
            };
            let mut mask = vec![0u8; mask_bytes];
            for (bit, is_zero) in zero_bits.iter().enumerate() {
                if *is_zero {
                    mask[bit / 8] |= 1 << (bit % 8);
                }
            }
            out.extend_from_slice(&mask);
        }
        // Values, in fragment order, checked against the
        // flattened schema slots.
        let mut slot_index = 0usize;
        let mut slot_cursor = 0usize;
        for (skip, _, value_num) in &stream.fragments {
            slot_index += usize::from(*skip);
            for _ in 0..*value_num {
                let prop = slots.get(slot_index).ok_or_else(|| {
                    serr(format!(
                        "slot {slot_index} beyond schema slots {} for {class}",
                        slots.len()
                    ))
                })?;
                let slot = &stream.slots[slot_cursor];
                match (prop, slot) {
                    (None, WalkSlot::Zero(None)) => {}
                    (Some(prop), WalkSlot::Zero(Some(name))) if name == &prop.name => {}
                    (Some(prop), WalkSlot::Value(name, value)) if name == &prop.name => {
                        self.encode_value(&mut out, value, &prop.ty)?;
                    }
                    _ => {
                        return Err(serr(format!(
                            "slot {slot_index} of the stream disagrees with the schema for {class}"
                        )));
                    }
                }
                slot_cursor += 1;
                slot_index += 1;
            }
        }
        Ok(out)
    }

    /// Render one mapped name from its stored words.
    fn render_mapped(&self, name: WalkName) -> SResult<String> {
        let (raw, number) = name;
        let index = raw & 0x3FFF_FFFF;
        let base = self
            .names
            .get(index as usize)
            .ok_or_else(|| {
                serr(format!(
                    "name index {index} out of range ({} names)",
                    self.names.len()
                ))
            })?
            .clone();
        if number > 0 {
            Ok(format!("{base}_{}", number - 1))
        } else {
            Ok(base)
        }
    }

    /// Read one `FMappedName` against the package name map,
    /// validating the index as the proven reader did.
    fn read_mapped(&self, cursor: &mut Reader<'_>) -> SResult<WalkName> {
        let raw = cursor.u32()?;
        let number = cursor.u32()?;
        self.render_mapped((raw, number))?;
        Ok((raw, number))
    }

    /// Render a typed stream as the census's property rows.
    fn render_stream(&self, stream: &WalkStream) -> SResult<Value> {
        let mut out: Vec<Value> = Vec::with_capacity(stream.slots.len());
        for slot in &stream.slots {
            match slot {
                WalkSlot::Zero(name) => {
                    out.push(json!({
                        "name": name,
                        "value": Value::Null,
                        "zero": true,
                    }));
                }
                WalkSlot::Value(name, value) => {
                    out.push(json!({"name": name, "value": self.render_value(value)?}));
                }
            }
        }
        Ok(Value::Array(out))
    }

    /// Render one typed value in the census's JSON grammar.
    fn render_value(&self, value: &WalkValue) -> SResult<Value> {
        Ok(match value {
            WalkValue::Byte(v) => json!(v),
            WalkValue::Bool(v) => json!(*v != 0),
            WalkValue::Int(v) => json!(v),
            WalkValue::Int8(v) => json!(v),
            WalkValue::Int16(v) => json!(v),
            WalkValue::Int64(v) => json!(v),
            WalkValue::UInt16(v) => json!(v),
            WalkValue::UInt32(v) => json!(v),
            WalkValue::UInt64(v) => json!(v),
            WalkValue::Float(v) => fnum(f64::from(*v)),
            WalkValue::Double(v) => fnum(*v),
            WalkValue::Name(name) => json!(self.render_mapped(*name)?),
            WalkValue::PackageIndex(v) => json!({"package_index": v}),
            WalkValue::SoftObject {
                package,
                asset,
                sub_path,
            } => json!({
                "package": self.render_mapped(*package)?,
                "asset": self.render_mapped(*asset)?,
                "sub_path": sub_path.text,
            }),
            WalkValue::Str(text) => json!(text.text),
            WalkValue::Enum { inner, enum_name } => {
                let raw = self.render_value(inner)?;
                render_enum(enum_name.as_deref(), &self.schema.enums, &raw)
            }
            WalkValue::StructStream { name, stream } => json!({
                "struct": name,
                "properties": self.render_stream(stream)?,
            }),
            WalkValue::Native(native) => self.render_native(native)?,
            WalkValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.render_value(item)?);
                }
                Value::Array(out)
            }
            WalkValue::Set { items, .. } => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.render_value(item)?);
                }
                Value::Array(out)
            }
            WalkValue::Map { pairs, .. } => {
                let mut out = Vec::with_capacity(pairs.len());
                for (key, value) in pairs {
                    out.push(json!({
                        "key": self.render_value(key)?,
                        "value": self.render_value(value)?,
                    }));
                }
                Value::Array(out)
            }
            WalkValue::Optional(inner) => match inner {
                None => Value::Null,
                Some(inner) => self.render_value(inner)?,
            },
            WalkValue::Delegate {
                package_index,
                name,
            } => json!({
                "package_index": package_index,
                "name": self.render_mapped(*name)?,
            }),
            WalkValue::MulticastDelegate(items) => {
                let mut out = Vec::with_capacity(items.len());
                for (package_index, name) in items {
                    out.push(json!({
                        "package_index": package_index,
                        "name": self.render_mapped(*name)?,
                    }));
                }
                Value::Array(out)
            }
            WalkValue::FieldPath { path, owner } => {
                let mut names = Vec::with_capacity(path.len());
                for name in path {
                    names.push(json!(self.render_mapped(*name)?));
                }
                json!({"path": names, "owner": owner})
            }
            WalkValue::Text(text) => render_text(text),
        })
    }

    /// Render one native struct value in the census's JSON
    /// grammar.
    fn render_native(&self, native: &WalkNative) -> SResult<Value> {
        Ok(match native {
            WalkNative::FrameNumber(value) => json!(value),
            WalkNative::FrameRange { lower, upper } => json!({
                "struct": "MovieSceneFrameRange",
                "properties": [
                    {"name": "LowerBound", "value": render_frame_range_bound(*lower)?},
                    {"name": "UpperBound", "value": render_frame_range_bound(*upper)?},
                ],
            }),
            WalkNative::Channel {
                name,
                double,
                pre,
                post,
                times,
                values,
                default,
                has_default,
                tick_num,
                tick_den,
                handles,
            } => {
                let mut rendered_values = Vec::with_capacity(values.len());
                for value in values {
                    rendered_values.push(render_channel_value(value, *double));
                }
                let mut rendered_handles = Vec::with_capacity(handles.len());
                for (handle, frame) in handles {
                    rendered_handles.push(json!({"frame": frame, "key_handle": handle}));
                }
                json!({
                    "struct": name,
                    "properties": [
                        {"name": "PreInfinityExtrap", "value": pre},
                        {"name": "PostInfinityExtrap", "value": post},
                        {"name": "Times", "value": times},
                        {"name": "Values", "value": rendered_values},
                        {"name": "DefaultValue", "value": render_walk_float(*default)},
                        {"name": "bHasDefaultValue", "value": has_default},
                        {"name": "KeyHandles", "value": rendered_handles},
                        {"name": "TickResolution", "value": {
                            "struct": "FrameRate",
                            "properties": [
                                {"name": "Numerator", "value": tick_num},
                                {"name": "Denominator", "value": tick_den},
                            ],
                        }},
                    ],
                })
            }
            WalkNative::Floats(values) => {
                let mut out = Vec::with_capacity(values.len());
                for value in values {
                    out.push(fnum(*value));
                }
                Value::Array(out)
            }
            WalkNative::LinearColor(components) => {
                let mut out = Vec::with_capacity(4);
                for component in components {
                    out.push(fnum(f64::from(*component)));
                }
                Value::Array(out)
            }
            WalkNative::Color(raw) => json!(raw.to_vec()),
            WalkNative::Guid(raw) => json!(
                raw.iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ),
            WalkNative::Ints(values) => json!(values),
            WalkNative::Box { min, max, valid } => json!({
                "min": render_f64s(min),
                "max": render_f64s(max),
                "valid": valid,
            }),
            WalkNative::Sphere { center, r } => json!({
                "center": render_f64s(center),
                "r": fnum(*r),
            }),
            WalkNative::Plane { base, w } => json!({
                "base": render_f64s(base),
                "w": fnum(*w),
            }),
        })
    }

    /// Walk one unversioned property stream for `class`.
    fn walk_stream(
        &mut self,
        cursor: &mut Reader<'_>,
        class: &str,
        depth: u32,
    ) -> SResult<WalkStream> {
        if depth > WALK_DEPTH_MAX {
            return Err(serr("nesting depth cap exceeded"));
        }
        let slots = self.flat(class)?.clone();
        // Read the whole fragment list before any values.
        let mut fragments: Vec<(u16, bool, u16)> = Vec::new();
        loop {
            let packed = cursor.u16()?;
            let skip = packed & 0x007F;
            let has_zero = packed & 0x0080 != 0;
            let value_num = packed >> 9;
            let is_last = packed & 0x0100 != 0;
            fragments.push((skip, has_zero, value_num));
            if is_last {
                break;
            }
            if fragments.len() > WALK_FRAGMENTS_MAX {
                return Err(serr("fragment count cap exceeded"));
            }
        }
        // The zero mask follows the fragments.
        let zero_bits: usize = fragments
            .iter()
            .filter(|(_, has_zero, _)| *has_zero)
            .map(|(_, _, value_num)| usize::from(*value_num))
            .sum();
        let mut zero_mask: Vec<bool> = Vec::with_capacity(zero_bits);
        if zero_bits > 0 {
            let mask_bytes = if zero_bits <= 8 {
                1
            } else if zero_bits <= 16 {
                2
            } else {
                zero_bits.div_ceil(32) * 4
            };
            let raw = cursor.take(mask_bytes)?;
            for bit in 0..zero_bits {
                zero_mask.push(raw[bit / 8] >> (bit % 8) & 1 == 1);
            }
        }
        let mut out: Vec<WalkSlot> = Vec::new();
        let mut slot_index: usize = 0;
        let mut zero_index: usize = 0;
        for (skip, has_zero, value_num) in &fragments {
            slot_index += usize::from(*skip);
            for _ in 0..*value_num {
                let prop = slots.get(slot_index).ok_or_else(|| {
                    serr(format!(
                        "slot {slot_index} beyond schema slots {} for {class}",
                        slots.len()
                    ))
                })?;
                let nonzero = if *has_zero {
                    let is_zero = zero_mask.get(zero_index).copied().unwrap_or(false);
                    zero_index += 1;
                    !is_zero
                } else {
                    true
                };
                match prop {
                    None => {
                        if nonzero {
                            return Err(serr(format!(
                                "nonzero value at gap slot {slot_index} in {class}"
                            )));
                        }
                        out.push(WalkSlot::Zero(None));
                    }
                    Some(prop) => {
                        if nonzero {
                            let value = self.read_typed(cursor, &prop.ty, depth)?;
                            out.push(WalkSlot::Value(prop.name.clone(), value));
                        } else {
                            out.push(WalkSlot::Zero(Some(prop.name.clone())));
                        }
                    }
                }
                slot_index += 1;
            }
        }
        Ok(WalkStream {
            fragments,
            slots: out,
        })
    }

    /// Read a collection element count, bounded.
    fn count(&self, cursor: &mut Reader<'_>, what: &str) -> SResult<i32> {
        let count = cursor.i32()?;
        if !(0..=WALK_ELEMENTS_MAX).contains(&count) {
            return Err(serr(format!("{what} count {count} out of bounds")));
        }
        Ok(count)
    }

    /// Read one value of the given schema type, in typed
    /// form.
    fn read_typed(
        &mut self,
        cursor: &mut Reader<'_>,
        ty: &PropType,
        depth: u32,
    ) -> SResult<WalkValue> {
        match ty {
            PropType::Byte => Ok(WalkValue::Byte(cursor.u8()?)),
            PropType::Bool => Ok(WalkValue::Bool(cursor.u8()?)),
            PropType::Int => Ok(WalkValue::Int(cursor.i32()?)),
            PropType::Int8 => Ok(WalkValue::Int8(cursor.i8()?)),
            PropType::Int16 => Ok(WalkValue::Int16(cursor.i16()?)),
            PropType::Int64 => Ok(WalkValue::Int64(cursor.i64()?)),
            PropType::UInt16 => Ok(WalkValue::UInt16(cursor.u16()?)),
            PropType::UInt32 => Ok(WalkValue::UInt32(cursor.u32()?)),
            PropType::UInt64 => Ok(WalkValue::UInt64(cursor.u64()?)),
            PropType::Float => Ok(WalkValue::Float(cursor.f32()?)),
            PropType::Double => Ok(WalkValue::Double(cursor.f64()?)),
            PropType::Name => Ok(WalkValue::Name(self.read_mapped(cursor)?)),
            PropType::Object
            | PropType::Class
            | PropType::WeakObject
            | PropType::LazyObject
            | PropType::Interface
            | PropType::AssetObject => Ok(WalkValue::PackageIndex(cursor.i32()?)),
            PropType::SoftObject | PropType::SoftClass => {
                let package = self.read_mapped(cursor)?;
                let asset = self.read_mapped(cursor)?;
                let sub_path = cursor.fstring_raw()?;
                Ok(WalkValue::SoftObject {
                    package,
                    asset,
                    sub_path,
                })
            }
            PropType::Str | PropType::Utf8Str | PropType::AnsiStr => {
                Ok(WalkValue::Str(cursor.fstring_raw()?))
            }
            PropType::Enum { inner, enum_name } => {
                let raw = self.read_typed(cursor, inner, depth)?;
                Ok(WalkValue::Enum {
                    inner: Box::new(raw),
                    enum_name: enum_name.clone(),
                })
            }
            PropType::Struct(name) => self.read_struct_typed(cursor, name, depth),
            PropType::Array(inner) => {
                let count = self.count(cursor, "array")?;
                let mut items = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    items.push(self.read_typed(cursor, inner, depth + 1)?);
                }
                Ok(WalkValue::Array(items))
            }
            PropType::Set(inner) => {
                let removed_count = self.count(cursor, "set removed")?;
                let mut removed = Vec::with_capacity(removed_count as usize);
                for _ in 0..removed_count {
                    removed.push(self.read_typed(cursor, inner, depth + 1)?);
                }
                let count = self.count(cursor, "set")?;
                let mut items = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    items.push(self.read_typed(cursor, inner, depth + 1)?);
                }
                Ok(WalkValue::Set { removed, items })
            }
            PropType::Map(key_ty, value_ty) => {
                let removed_count = self.count(cursor, "map removed")?;
                let mut removed = Vec::with_capacity(removed_count as usize);
                for _ in 0..removed_count {
                    let key = self.read_typed(cursor, key_ty, depth + 1)?;
                    let value = self.read_typed(cursor, value_ty, depth + 1)?;
                    removed.push((key, value));
                }
                let count = self.count(cursor, "map")?;
                let mut pairs = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let key = self.read_typed(cursor, key_ty, depth + 1)?;
                    let value = self.read_typed(cursor, value_ty, depth + 1)?;
                    pairs.push((key, value));
                }
                Ok(WalkValue::Map { removed, pairs })
            }
            PropType::Optional(inner) => {
                if cursor.u8()? == 0 {
                    Ok(WalkValue::Optional(None))
                } else {
                    Ok(WalkValue::Optional(Some(Box::new(
                        self.read_typed(cursor, inner, depth)?,
                    ))))
                }
            }
            PropType::Delegate | PropType::MulticastInlineDelegate => {
                let package_index = cursor.i32()?;
                let name = self.read_mapped(cursor)?;
                Ok(WalkValue::Delegate {
                    package_index,
                    name,
                })
            }
            PropType::MulticastDelegate => {
                let count = self.count(cursor, "delegate")?;
                let mut items = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let package_index = cursor.i32()?;
                    let name = self.read_mapped(cursor)?;
                    items.push((package_index, name));
                }
                Ok(WalkValue::MulticastDelegate(items))
            }
            PropType::FieldPath => {
                let count = self.count(cursor, "field path")?;
                let mut path = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    path.push(self.read_mapped(cursor)?);
                }
                let owner = cursor.i32()?;
                Ok(WalkValue::FieldPath { path, owner })
            }
            PropType::Text => Ok(WalkValue::Text(read_text_typed(cursor)?)),
            PropType::VerseString | PropType::VerseDynamic | PropType::VerseFunction => Err(serr(
                format!("property type {ty:?} has no unversioned reader"),
            )),
            PropType::Unknown(tag) => Err(serr(format!(
                "unknown property type byte {tag} has no unversioned reader"
            ))),
        }
    }

    /// Read one natively serialised MovieScene channel
    /// (float or double): extrapolation bytes, the Times and
    /// Values bulk arrays (element size + count + elements),
    /// the default value, the default flag, the tick
    /// resolution, and the key-handle map. The layout is the
    /// engine's channel `Serialize` form, fitted byte-exactly
    /// on the corpus; every framing fact the reader relies on
    /// (bulk element sizes, the times/values count pairing,
    /// the default flag, the tick denominator) is validated
    /// and a disagreement refuses by name.
    fn read_channel(
        &mut self,
        cursor: &mut Reader<'_>,
        name: &str,
        double: bool,
    ) -> SResult<WalkNative> {
        let pre = cursor.u8()?;
        let post = cursor.u8()?;
        let times_size = cursor.i32()?;
        if times_size != 4 {
            return Err(serr(format!(
                "native {name} times element size {times_size} is not the frame-number size 4"
            )));
        }
        let times_count = self.count(cursor, "channel times")?;
        let mut times = Vec::with_capacity(times_count as usize);
        for _ in 0..times_count {
            times.push(cursor.i32()?);
        }
        let value_size = cursor.i32()?;
        let expected_size: i32 = if double { 32 } else { 28 };
        if value_size != expected_size {
            return Err(serr(format!(
                "native {name} value element size {value_size} is not {expected_size}"
            )));
        }
        let values_count = self.count(cursor, "channel values")?;
        if values_count != times_count {
            return Err(serr(format!(
                "native {name} carries {values_count} values for {times_count} times"
            )));
        }
        let mut values = Vec::with_capacity(values_count as usize);
        for _ in 0..values_count {
            values.push(read_channel_value(cursor, double)?);
        }
        let default = if double {
            WalkFloat::F64(cursor.f64()?)
        } else {
            WalkFloat::F32(cursor.f32()?)
        };
        let has_default_raw = cursor.i32()?;
        let has_default = match has_default_raw {
            0 => false,
            1 => true,
            other => {
                return Err(serr(format!(
                    "native {name} default flag {other} is not 0 or 1"
                )));
            }
        };
        let tick_num = cursor.i32()?;
        let tick_den = cursor.i32()?;
        if tick_den <= 0 {
            return Err(serr(format!(
                "native {name} tick resolution denominator {tick_den} is not positive"
            )));
        }
        let handles_count = self.count(cursor, "channel key handles")?;
        let mut handles = Vec::with_capacity(handles_count as usize);
        for _ in 0..handles_count {
            let handle = cursor.i32()?;
            let frame = cursor.i32()?;
            handles.push((handle, frame));
        }
        Ok(WalkNative::Channel {
            name: name.to_string(),
            double,
            pre,
            post,
            times,
            values,
            default,
            has_default,
            tick_num,
            tick_den,
            handles,
        })
    }

    /// Read a struct value: a native layout when the struct
    /// is in the native table, else a nested stream.
    fn read_struct_typed(
        &mut self,
        cursor: &mut Reader<'_>,
        name: &str,
        depth: u32,
    ) -> SResult<WalkValue> {
        match name {
            // Native-serialised structs (the engine's
            // `WithSerializer` form): a bare binary layout,
            // never a nested unversioned stream. Each reader
            // validates its framing and refuses by name.
            "FrameNumber" => Ok(WalkValue::Native(WalkNative::FrameNumber(cursor.i32()?))),
            "MovieSceneFrameRange" => Ok(WalkValue::Native(read_frame_range(cursor)?)),
            "MovieSceneFloatChannel" => {
                Ok(WalkValue::Native(self.read_channel(cursor, name, false)?))
            }
            "MovieSceneDoubleChannel" => {
                Ok(WalkValue::Native(self.read_channel(cursor, name, true)?))
            }
            "Vector" | "Rotator" => Ok(WalkValue::Native(WalkNative::Floats(read_f64_vec(
                cursor, 3,
            )?))),
            "Vector2D" => Ok(WalkValue::Native(WalkNative::Floats(read_f64_vec(
                cursor, 2,
            )?))),
            "Vector4" | "Quat" => Ok(WalkValue::Native(WalkNative::Floats(read_f64_vec(
                cursor, 4,
            )?))),
            "LinearColor" => {
                let mut components = [0f32; 4];
                for component in &mut components {
                    *component = cursor.f32()?;
                }
                Ok(WalkValue::Native(WalkNative::LinearColor(components)))
            }
            "Color" => {
                let raw = cursor.take(4)?;
                Ok(WalkValue::Native(WalkNative::Color(
                    raw.try_into().map_err(|_| serr("short color read"))?,
                )))
            }
            "Guid" | "GUID" => {
                let raw = cursor.take(16)?;
                Ok(WalkValue::Native(WalkNative::Guid(
                    raw.try_into().map_err(|_| serr("short guid read"))?,
                )))
            }
            "IntPoint" => Ok(WalkValue::Native(WalkNative::Ints(vec![
                cursor.i32()?,
                cursor.i32()?,
            ]))),
            "IntVector" => Ok(WalkValue::Native(WalkNative::Ints(vec![
                cursor.i32()?,
                cursor.i32()?,
                cursor.i32()?,
            ]))),
            "Box" => Ok(WalkValue::Native(WalkNative::Box {
                min: read_f64_triple(cursor)?,
                max: read_f64_triple(cursor)?,
                valid: cursor.u8()?,
            })),
            "Sphere" => Ok(WalkValue::Native(WalkNative::Sphere {
                center: read_f64_triple(cursor)?,
                r: cursor.f64()?,
            })),
            "Plane" => Ok(WalkValue::Native(WalkNative::Plane {
                base: read_f64_triple(cursor)?,
                w: cursor.f64()?,
            })),
            _ => {
                let stream = self.walk_stream(cursor, name, depth + 1)?;
                Ok(WalkValue::StructStream {
                    name: name.to_string(),
                    stream,
                })
            }
        }
    }

    /// Encode one typed value under its schema type.
    fn encode_value(&mut self, out: &mut Vec<u8>, value: &WalkValue, ty: &PropType) -> SResult<()> {
        match (value, ty) {
            (WalkValue::Byte(v), PropType::Byte) => out.push(*v),
            (WalkValue::Bool(v), PropType::Bool) => out.push(*v),
            (WalkValue::Int(v), PropType::Int) => out.extend_from_slice(&v.to_le_bytes()),
            (WalkValue::Int8(v), PropType::Int8) => out.extend_from_slice(&v.to_le_bytes()),
            (WalkValue::Int16(v), PropType::Int16) => out.extend_from_slice(&v.to_le_bytes()),
            (WalkValue::Int64(v), PropType::Int64) => out.extend_from_slice(&v.to_le_bytes()),
            (WalkValue::UInt16(v), PropType::UInt16) => out.extend_from_slice(&v.to_le_bytes()),
            (WalkValue::UInt32(v), PropType::UInt32) => out.extend_from_slice(&v.to_le_bytes()),
            (WalkValue::UInt64(v), PropType::UInt64) => out.extend_from_slice(&v.to_le_bytes()),
            (WalkValue::Float(v), PropType::Float) => out.extend_from_slice(&v.to_le_bytes()),
            (WalkValue::Double(v), PropType::Double) => out.extend_from_slice(&v.to_le_bytes()),
            (WalkValue::Name(name), PropType::Name) => encode_mapped(out, *name),
            (
                WalkValue::PackageIndex(v),
                PropType::Object
                | PropType::Class
                | PropType::WeakObject
                | PropType::LazyObject
                | PropType::Interface
                | PropType::AssetObject,
            ) => out.extend_from_slice(&v.to_le_bytes()),
            (
                WalkValue::SoftObject {
                    package,
                    asset,
                    sub_path,
                },
                PropType::SoftObject | PropType::SoftClass,
            ) => {
                encode_mapped(out, *package);
                encode_mapped(out, *asset);
                encode_fstring(out, sub_path);
            }
            (WalkValue::Str(text), PropType::Str | PropType::Utf8Str | PropType::AnsiStr) => {
                encode_fstring(out, text);
            }
            (
                WalkValue::Enum { inner, .. },
                PropType::Enum {
                    inner: inner_ty, ..
                },
            ) => self.encode_value(out, inner, inner_ty)?,
            (WalkValue::StructStream { name, stream }, PropType::Struct(expected))
                if name == expected =>
            {
                let encoded = self.encode(stream, name)?;
                out.extend_from_slice(&encoded);
            }
            (WalkValue::Native(native), PropType::Struct(name))
                if native_struct_name(native) == Some(name.as_str())
                    || matches!(name.as_str(), "Guid" | "GUID")
                        && matches!(native, WalkNative::Guid(_)) =>
            {
                encode_native(out, native)?;
            }
            (WalkValue::Native(WalkNative::Floats(values)), PropType::Struct(name))
                if matches!(
                    (name.as_str(), values.len()),
                    ("Vector", 3)
                        | ("Rotator", 3)
                        | ("Vector2D", 2)
                        | ("Vector4", 4)
                        | ("Quat", 4)
                ) =>
            {
                encode_native(out, &WalkNative::Floats(values.clone()))?;
            }
            (WalkValue::Native(WalkNative::Ints(values)), PropType::Struct(name))
                if matches!((name.as_str(), values.len()), ("IntVector", 3) | ("IntPoint", 2)) =>
            {
                encode_native(out, &WalkNative::Ints(values.clone()))?;
            }
            (WalkValue::Array(items), PropType::Array(inner)) => {
                encode_count(out, items.len(), "array")?;
                for item in items {
                    self.encode_value(out, item, inner)?;
                }
            }
            (WalkValue::Set { removed, items }, PropType::Set(inner)) => {
                encode_count(out, removed.len(), "set removed")?;
                for item in removed {
                    self.encode_value(out, item, inner)?;
                }
                encode_count(out, items.len(), "set")?;
                for item in items {
                    self.encode_value(out, item, inner)?;
                }
            }
            (WalkValue::Map { removed, pairs }, PropType::Map(key_ty, value_ty)) => {
                encode_count(out, removed.len(), "map removed")?;
                for (key, value) in removed {
                    self.encode_value(out, key, key_ty)?;
                    self.encode_value(out, value, value_ty)?;
                }
                encode_count(out, pairs.len(), "map")?;
                for (key, value) in pairs {
                    self.encode_value(out, key, key_ty)?;
                    self.encode_value(out, value, value_ty)?;
                }
            }
            (WalkValue::Optional(inner), PropType::Optional(inner_ty)) => match inner {
                None => out.push(0),
                Some(value) => {
                    out.push(1);
                    self.encode_value(out, value, inner_ty)?;
                }
            },
            (
                WalkValue::Delegate {
                    package_index,
                    name,
                },
                PropType::Delegate | PropType::MulticastInlineDelegate,
            ) => {
                out.extend_from_slice(&package_index.to_le_bytes());
                encode_mapped(out, *name);
            }
            (WalkValue::MulticastDelegate(items), PropType::MulticastDelegate) => {
                encode_count(out, items.len(), "delegate")?;
                for (package_index, name) in items {
                    out.extend_from_slice(&package_index.to_le_bytes());
                    encode_mapped(out, *name);
                }
            }
            (WalkValue::FieldPath { path, owner }, PropType::FieldPath) => {
                encode_count(out, path.len(), "field path")?;
                for name in path {
                    encode_mapped(out, *name);
                }
                out.extend_from_slice(&owner.to_le_bytes());
            }
            (WalkValue::Text(text), PropType::Text) => encode_text(out, text),
            _ => {
                return Err(serr(format!(
                    "value does not match schema type {ty:?} during encode"
                )));
            }
        }
        Ok(())
    }
}

/// The empty flattened list (never indexed; `flat` errors
/// first for absent classes).
static EMPTY_FLAT: Vec<Option<PropDef>> = Vec::new();

/// The schema struct name a native value serialises as,
/// where the name is fixed by the variant. Channels carry
/// their own name; `Floats` and `Ints` cover several names
/// each and return `None` (any struct slot accepts them —
/// their widths are checked by the byte reconciliation).
fn native_struct_name(native: &WalkNative) -> Option<&str> {
    match native {
        WalkNative::FrameNumber(_) => Some("FrameNumber"),
        WalkNative::FrameRange { .. } => Some("MovieSceneFrameRange"),
        WalkNative::Channel { name, .. } => Some(name.as_str()),
        WalkNative::LinearColor(_) => Some("LinearColor"),
        WalkNative::Color(_) => Some("Color"),
        WalkNative::Guid(_) => Some("Guid"),
        WalkNative::Box { .. } => Some("Box"),
        WalkNative::Sphere { .. } => Some("Sphere"),
        WalkNative::Plane { .. } => Some("Plane"),
        WalkNative::Floats(_) | WalkNative::Ints(_) => None,
    }
}

/// Write one mapped name's stored words.
fn encode_mapped(out: &mut Vec<u8>, name: WalkName) {
    out.extend_from_slice(&name.0.to_le_bytes());
    out.extend_from_slice(&name.1.to_le_bytes());
}

/// Write an `FString` exactly as stored: length word, then
/// the raw stored bytes.
fn encode_fstring(out: &mut Vec<u8>, text: &WalkFString) {
    out.extend_from_slice(&text.count.to_le_bytes());
    out.extend_from_slice(&text.raw);
}

/// Write a collection count, bounded as the reader bounds it.
fn encode_count(out: &mut Vec<u8>, count: usize, what: &str) -> SResult<()> {
    let count =
        i32::try_from(count).map_err(|_| serr(format!("{what} count {count} out of bounds")))?;
    if !(0..=WALK_ELEMENTS_MAX).contains(&count) {
        return Err(serr(format!("{what} count {count} out of bounds")));
    }
    out.extend_from_slice(&count.to_le_bytes());
    Ok(())
}

/// Write one float in its stored width.
fn encode_walk_float(out: &mut Vec<u8>, value: WalkFloat) {
    match value {
        WalkFloat::F32(v) => out.extend_from_slice(&v.to_le_bytes()),
        WalkFloat::F64(v) => out.extend_from_slice(&v.to_le_bytes()),
    }
}

/// Encode one native struct value in its stored layout.
fn encode_native(out: &mut Vec<u8>, native: &WalkNative) -> SResult<()> {
    match native {
        WalkNative::FrameNumber(value) => out.extend_from_slice(&value.to_le_bytes()),
        WalkNative::FrameRange { lower, upper } => {
            for (kind, value) in [lower, upper] {
                out.push(*kind);
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        WalkNative::Channel {
            double,
            pre,
            post,
            times,
            values,
            default,
            has_default,
            tick_num,
            tick_den,
            handles,
            ..
        } => {
            out.push(*pre);
            out.push(*post);
            out.extend_from_slice(&4i32.to_le_bytes());
            encode_count(out, times.len(), "channel times")?;
            for time in times {
                out.extend_from_slice(&time.to_le_bytes());
            }
            let value_size: i32 = if *double { 32 } else { 28 };
            out.extend_from_slice(&value_size.to_le_bytes());
            encode_count(out, values.len(), "channel values")?;
            for value in values {
                encode_channel_value(out, value, *double)?;
            }
            encode_walk_float(out, *default);
            out.extend_from_slice(&i32::from(*has_default).to_le_bytes());
            out.extend_from_slice(&tick_num.to_le_bytes());
            out.extend_from_slice(&tick_den.to_le_bytes());
            encode_count(out, handles.len(), "channel key handles")?;
            for (handle, frame) in handles {
                out.extend_from_slice(&handle.to_le_bytes());
                out.extend_from_slice(&frame.to_le_bytes());
            }
        }
        WalkNative::Floats(values) => {
            for value in values {
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        WalkNative::LinearColor(components) => {
            for component in components {
                out.extend_from_slice(&component.to_le_bytes());
            }
        }
        WalkNative::Color(raw) => out.extend_from_slice(raw),
        WalkNative::Guid(raw) => out.extend_from_slice(raw),
        WalkNative::Ints(values) => {
            for value in values {
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        WalkNative::Box { min, max, valid } => {
            for value in min.iter().chain(max.iter()) {
                out.extend_from_slice(&value.to_le_bytes());
            }
            out.push(*valid);
        }
        WalkNative::Sphere { center, r } => {
            for value in center {
                out.extend_from_slice(&value.to_le_bytes());
            }
            out.extend_from_slice(&r.to_le_bytes());
        }
        WalkNative::Plane { base, w } => {
            for value in base {
                out.extend_from_slice(&value.to_le_bytes());
            }
            out.extend_from_slice(&w.to_le_bytes());
        }
    }
    Ok(())
}

/// Encode one channel key: value, tangent block, mode
/// bytes and the stored padding byte.
fn encode_channel_value(out: &mut Vec<u8>, value: &WalkChannelValue, double: bool) -> SResult<()> {
    match (double, value.value) {
        (true, WalkFloat::F64(_)) | (false, WalkFloat::F32(_)) => {}
        _ => return Err(serr("channel value width disagrees with its channel")),
    }
    encode_walk_float(out, value.value);
    out.extend_from_slice(&value.arrive.to_le_bytes());
    out.extend_from_slice(&value.leave.to_le_bytes());
    out.extend_from_slice(&value.arrive_weight.to_le_bytes());
    out.push(value.interp_mode);
    out.push(value.tangent_mode);
    out.push(value.weight_mode);
    out.push(value.padding);
    Ok(())
}

/// Encode an `FText` value: flags byte, history byte, and
/// the history payload.
fn encode_text(out: &mut Vec<u8>, text: &WalkText) {
    match text {
        WalkText::Base {
            flags,
            namespace,
            key,
            source,
        } => {
            out.push(*flags);
            out.push(0);
            encode_fstring(out, namespace);
            encode_fstring(out, key);
            encode_fstring(out, source);
        }
        WalkText::None { flags } => {
            out.push(*flags);
            out.extend_from_slice(&(-1i8).to_le_bytes());
        }
        WalkText::StringTable { flags, table, key } => {
            out.push(*flags);
            out.push(17);
            out.extend_from_slice(&table.to_le_bytes());
            encode_fstring(out, key);
        }
    }
}

/// Render a stored-width float as a JSON number.
fn render_walk_float(value: WalkFloat) -> Value {
    match value {
        WalkFloat::F32(v) => fnum(f64::from(v)),
        WalkFloat::F64(v) => fnum(v),
    }
}

/// Render three f64 values as a JSON array.
fn render_f64s(values: &[f64; 3]) -> Value {
    Value::Array(values.iter().map(|value| fnum(*value)).collect())
}

/// One range bound type name, by the engine's
/// `ERangeBoundTypes` order; an out-of-range byte refuses.
fn range_bound_type(byte: u8) -> SResult<&'static str> {
    match byte {
        0 => Ok("ERangeBoundTypes::Inclusive"),
        1 => Ok("ERangeBoundTypes::Exclusive"),
        2 => Ok("ERangeBoundTypes::Open"),
        other => Err(serr(format!(
            "native frame range bound type {other} is not a range bound type"
        ))),
    }
}

/// Render one bound of a natively serialised frame range.
fn render_frame_range_bound(bound: (u8, i32)) -> SResult<Value> {
    let (kind, value) = bound;
    Ok(json!({
        "struct": "FrameNumberRangeBound",
        "properties": [
            {"name": "Type", "value": range_bound_type(kind)?},
            {"name": "Value", "value": value},
        ],
    }))
}

/// Read a natively serialised `TRange<FFrameNumber>` (the
/// `MovieSceneFrameRange` struct, which carries no schema
/// slots): the lower bound, then the upper bound.
fn read_frame_range(cursor: &mut Reader<'_>) -> SResult<WalkNative> {
    fn bound(cursor: &mut Reader<'_>) -> SResult<(u8, i32)> {
        let kind = cursor.u8()?;
        range_bound_type(kind)?;
        let value = cursor.i32()?;
        Ok((kind, value))
    }
    let lower = bound(cursor)?;
    let upper = bound(cursor)?;
    Ok(WalkNative::FrameRange { lower, upper })
}

/// Read one natively serialised channel value (a float or
/// double key): the key value, then the shared 24-byte
/// tangent block (arrive/leave tangents as f64, the arrive
/// tangent weight as f32, and the interp / tangent /
/// tangent-weight mode bytes plus a padding byte).
fn read_channel_value(cursor: &mut Reader<'_>, double: bool) -> SResult<WalkChannelValue> {
    let value = if double {
        WalkFloat::F64(cursor.f64()?)
    } else {
        WalkFloat::F32(cursor.f32()?)
    };
    let arrive = cursor.f64()?;
    let leave = cursor.f64()?;
    let arrive_weight = cursor.f32()?;
    let interp_mode = cursor.u8()?;
    if interp_mode > 5 {
        return Err(serr(format!(
            "native channel value interp mode {interp_mode} is not a rich-curve mode"
        )));
    }
    let tangent_mode = cursor.u8()?;
    let weight_mode = cursor.u8()?;
    let padding = cursor.u8()?;
    Ok(WalkChannelValue {
        value,
        arrive,
        leave,
        arrive_weight,
        interp_mode,
        tangent_mode,
        weight_mode,
        padding,
    })
}

/// Render one channel value in the census's JSON grammar.
fn render_channel_value(value: &WalkChannelValue, double: bool) -> Value {
    let struct_name = if double {
        "MovieSceneDoubleValue"
    } else {
        "MovieSceneFloatValue"
    };
    json!({
        "struct": struct_name,
        "properties": [
            {"name": "Value", "value": render_walk_float(value.value)},
            {"name": "Tangent", "value": {
                "struct": "MovieSceneTangentData",
                "properties": [
                    {"name": "ArriveTangent", "value": fnum(value.arrive)},
                    {"name": "LeaveTangent", "value": fnum(value.leave)},
                    {"name": "ArriveTangentWeight", "value": fnum(f64::from(value.arrive_weight))},
                    {"name": "TangentWeightMode", "value": value.weight_mode},
                ],
            }},
            {"name": "InterpMode", "value": value.interp_mode},
            {"name": "TangentMode", "value": value.tangent_mode},
        ],
    })
}

/// Read `count` f64 values.
fn read_f64_vec(cursor: &mut Reader<'_>, count: usize) -> SResult<Vec<f64>> {
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(cursor.f64()?);
    }
    Ok(items)
}

/// Read three f64 values as an array.
fn read_f64_triple(cursor: &mut Reader<'_>) -> SResult<[f64; 3]> {
    Ok([cursor.f64()?, cursor.f64()?, cursor.f64()?])
}

/// Render an enum value: `Enum::Member` when the schema
/// resolves it, else the raw value.
fn render_enum(
    enum_name: Option<&str>,
    enums: &BTreeMap<String, BTreeMap<u64, String>>,
    raw: &Value,
) -> Value {
    let Some(enum_name) = enum_name else {
        return raw.clone();
    };
    let numeric = raw.as_u64().or_else(|| raw.as_i64().map(|v| v as u64));
    if let Some(value) = numeric
        && let Some(member) = enums.get(enum_name).and_then(|table| table.get(&value))
    {
        return json!(format!("{enum_name}::{member}"));
    }
    json!(format!("{enum_name}::{raw}"))
}

/// Read an `FText` value in typed form; unsupported
/// history kinds are a named refusal, never a guess.
fn read_text_typed(cursor: &mut Reader<'_>) -> SResult<WalkText> {
    let flags = cursor.u8()?;
    let history = cursor.i8()?;
    match history {
        0 => {
            let namespace = cursor.fstring_raw()?;
            let key = cursor.fstring_raw()?;
            let source = cursor.fstring_raw()?;
            Ok(WalkText::Base {
                flags,
                namespace,
                key,
                source,
            })
        }
        -1 => Ok(WalkText::None { flags }),
        17 => {
            let table = cursor.u64()?;
            let key = cursor.fstring_raw()?;
            Ok(WalkText::StringTable { flags, table, key })
        }
        other => Err(serr(format!("text history {other} unsupported"))),
    }
}

/// Render an `FText` value in the census's JSON grammar.
fn render_text(text: &WalkText) -> Value {
    match text {
        WalkText::Base {
            namespace,
            key,
            source,
            ..
        } => json!({
            "namespace": namespace.text,
            "key": key.text,
            "source": source.text,
        }),
        WalkText::None { flags } => json!({"flags": flags}),
        WalkText::StringTable { table, key, .. } => json!({
            "table": table,
            "key": key.text,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixture name table indices.
    const N_ENUM: i32 = 1;
    const N_ALPHA: i32 = 2;
    const N_BETA: i32 = 3;
    const N_INNER: i32 = 4;
    const N_COUNT: i32 = 5;
    const N_MODE: i32 = 6;
    const N_TAGS: i32 = 7;
    const N_FLAG: i32 = 8;
    const N_WIDGET: i32 = 9;
    const N_INNER_REF: i32 = 10;

    fn fixture_names() -> Vec<&'static str> {
        vec![
            "None",
            "ETestEnum",
            "Alpha",
            "Beta",
            "Inner",
            "Count",
            "Mode",
            "Tags",
            "Flag",
            "Widget",
            "InnerRef",
        ]
    }

    fn push_fstring(out: &mut Vec<u8>, text: &str) {
        let len = (text.len() + 1) as i32;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(text.as_bytes());
        out.push(0);
    }

    /// Build the fixture schema body: one enum (Alpha=0,
    /// Beta=1), struct Inner { Count: Int }, struct Widget
    /// { InnerRef: Inner, Mode: Enum<Byte>, Tags: [Name],
    /// Flag: Bool }.
    fn fixture_body(version: u8) -> Vec<u8> {
        let names = fixture_names();
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&(names.len() as u32).to_le_bytes());
        for name in &names {
            if version >= 2 {
                body.extend_from_slice(&(name.len() as u16).to_le_bytes());
            } else {
                body.push(name.len() as u8);
            }
            body.extend_from_slice(name.as_bytes());
        }
        // One enum.
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&N_ENUM.to_le_bytes());
        if version >= 3 {
            body.extend_from_slice(&2u16.to_le_bytes());
        } else {
            body.push(2u8);
        }
        if version >= 4 {
            for (value, member) in [(0u64, N_ALPHA), (1u64, N_BETA)] {
                body.extend_from_slice(&value.to_le_bytes());
                body.extend_from_slice(&member.to_le_bytes());
            }
        } else {
            body.extend_from_slice(&N_ALPHA.to_le_bytes());
            body.extend_from_slice(&N_BETA.to_le_bytes());
        }
        // Two structs.
        body.extend_from_slice(&2u32.to_le_bytes());
        // Inner: prop_count 1, one serialized prop.
        body.extend_from_slice(&N_INNER.to_le_bytes());
        body.extend_from_slice(&(-1i32).to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // slot
        body.push(1); // array dim
        body.extend_from_slice(&N_COUNT.to_le_bytes());
        body.push(2); // IntProperty
        // Widget: prop_count 4, four serialized props.
        body.extend_from_slice(&N_WIDGET.to_le_bytes());
        body.extend_from_slice(&(-1i32).to_le_bytes());
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&4u16.to_le_bytes());
        // slot 0: InnerRef: StructProperty(Inner)
        body.extend_from_slice(&0u16.to_le_bytes());
        body.push(1);
        body.extend_from_slice(&N_INNER_REF.to_le_bytes());
        body.push(9);
        body.extend_from_slice(&N_INNER.to_le_bytes());
        // slot 1: Mode: EnumProperty(Byte, ETestEnum)
        body.extend_from_slice(&1u16.to_le_bytes());
        body.push(1);
        body.extend_from_slice(&N_MODE.to_le_bytes());
        body.push(26);
        body.push(0); // ByteProperty inner
        body.extend_from_slice(&N_ENUM.to_le_bytes());
        // slot 2: Tags: ArrayProperty(NameProperty)
        body.extend_from_slice(&2u16.to_le_bytes());
        body.push(1);
        body.extend_from_slice(&N_TAGS.to_le_bytes());
        body.push(8);
        body.push(5); // NameProperty inner
        // slot 3: Flag: BoolProperty
        body.extend_from_slice(&3u16.to_le_bytes());
        body.push(1);
        body.extend_from_slice(&N_FLAG.to_le_bytes());
        body.push(1);
        body
    }

    /// Wrap a body in a .usmap container of the given
    /// version and compression (0 = none, 3 = zstd).
    fn wrap_usmap(version: u8, compression: u8, body: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0x30C4u16.to_le_bytes());
        out.push(version);
        if version >= 5 {
            out.extend_from_slice(&1i32.to_le_bytes()); // versioning present
            out.extend_from_slice(&5u16.to_le_bytes());
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(&12345u32.to_le_bytes());
            push_fstring(&mut out, "++UE5+Release-5.4");
            out.extend_from_slice(&0i32.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes()); // custom versions
            out.extend_from_slice(&0u32.to_le_bytes()); // NetCL
        } else if version >= 1 {
            out.extend_from_slice(&0i32.to_le_bytes()); // no versioning
        }
        out.push(compression);
        let stored = if compression == 3 {
            zstd::bulk::compress(body, 3).expect("zstd compress")
        } else {
            body.to_vec()
        };
        out.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&stored);
        out
    }

    #[test]
    fn validation_parse_v0_and_v3() {
        for version in [0u8, 3u8] {
            let bytes = wrap_usmap(version, 0, &fixture_body(version));
            let schema = parse_usmap(&bytes).expect("fixture parses");
            assert_eq!(schema.names.len(), 11);
            assert_eq!(schema.structs.len(), 2);
            assert_eq!(
                schema.enums["ETestEnum"][&1u64], "Beta",
                "version {version}"
            );
            let flat = flatten(&schema, "Widget").expect("flatten");
            assert_eq!(flat.len(), 4);
            assert_eq!(flat[0].as_ref().map(|p| p.name.as_str()), Some("InnerRef"));
            assert_eq!(flat[3].as_ref().map(|p| p.name.as_str()), Some("Flag"));
        }
    }

    #[test]
    fn validation_parse_v5_engine_version() {
        let bytes = wrap_usmap(5, 0, &fixture_body(5));
        let schema = parse_usmap(&bytes).expect("fixture parses");
        let engine = schema.engine_version.expect("engine version");
        assert!(engine.starts_with("5.4.4 cl12345"), "{engine}");
    }

    #[test]
    fn validation_parse_zstd_body() {
        let bytes = wrap_usmap(3, 3, &fixture_body(3));
        let schema = parse_usmap(&bytes).expect("zstd fixture parses");
        assert_eq!(schema.structs.len(), 2);
    }

    #[test]
    fn adversarial_bad_magic_and_truncation_refused() {
        let mut bytes = wrap_usmap(3, 0, &fixture_body(3));
        bytes[0] = 0;
        assert!(parse_usmap(&bytes).is_err());
        let good = wrap_usmap(3, 0, &fixture_body(3));
        assert!(parse_usmap(&good[..good.len() - 3]).is_err());
        assert!(parse_usmap(&[0u8; 4]).is_err());
    }

    #[test]
    fn adversarial_oodle_and_unknown_compression_refused() {
        for compression in [1u8, 9u8] {
            let bytes = wrap_usmap(3, compression, &fixture_body(3));
            let error = parse_usmap(&bytes).expect_err("must refuse");
            assert!(
                error.0.contains("compression") || error.0.contains("not supported"),
                "compression {compression}: {error}"
            );
        }
    }

    /// Widget payload: one fragment (4 values, zero mask
    /// 0b1010: Mode and Flag are zero), InnerRef stream with
    /// Count = 42, Tags = [package names 2 and 1], then the
    /// 4-byte trailer every corpus export carries.
    fn widget_payload() -> Vec<u8> {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&0x0980u16.to_le_bytes()); // frag
        payload.push(0b1010); // zero mask
        // InnerRef: nested fragment (1 value, last), Count.
        payload.extend_from_slice(&0x0300u16.to_le_bytes());
        payload.extend_from_slice(&42i32.to_le_bytes());
        // Tags: count 2, mapped names (2, 0) and (1, 0).
        payload.extend_from_slice(&2i32.to_le_bytes());
        payload.extend_from_slice(&2u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&[0; 4]); // trailer
        payload
    }

    fn package_names() -> Vec<String> {
        vec!["Zero".to_string(), "One".to_string(), "Two".to_string()]
    }

    #[test]
    fn validation_widget_stream_decodes() {
        let bytes = wrap_usmap(3, 0, &fixture_body(3));
        let schema = parse_usmap(&bytes).expect("schema");
        let names = package_names();
        let mut walker = ZenWalker::new(&schema, &names);
        let decoded = walker
            .decode(&widget_payload(), "Widget")
            .expect("widget decodes");
        assert_eq!(decoded.trailing_bytes, 4);
        let props = decoded.properties.as_array().expect("props");
        assert_eq!(props.len(), 4);
        assert_eq!(props[0]["name"], json!("InnerRef"));
        assert_eq!(props[0]["value"]["struct"], json!("Inner"));
        assert_eq!(props[0]["value"]["properties"][0]["value"], json!(42));
        assert_eq!(props[1]["name"], json!("Mode"));
        assert_eq!(props[1]["zero"], json!(true));
        assert_eq!(props[2]["value"], json!(["Two", "One"]));
        assert_eq!(props[3]["zero"], json!(true));
    }

    /// Widget payload variant whose zero mask (0b0010)
    /// leaves Flag nonzero, so Flag's value is read: the
    /// corrupted-schema control needs a live read of the
    /// poisoned slot (a zero-masked slot is never read).
    fn widget_payload_flag_live() -> Vec<u8> {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&0x0980u16.to_le_bytes()); // frag
        payload.push(0b0010); // zero mask: only Mode is zero
        payload.extend_from_slice(&0x0300u16.to_le_bytes());
        payload.extend_from_slice(&42i32.to_le_bytes());
        payload.extend_from_slice(&2i32.to_le_bytes());
        payload.extend_from_slice(&2u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&[0; 4]); // trailer
        payload
    }

    #[test]
    fn adversarial_wrong_type_schema_is_refused() {
        // Flip Flag's type byte (last byte of the body) from
        // Bool(1) to Double(7): with Flag live, the walker
        // then overruns the payload and must refuse, never
        // partially decode.
        let mut body = fixture_body(3);
        let last = body.len() - 1;
        assert_eq!(body[last], 1);
        body[last] = 7;
        let bytes = wrap_usmap(3, 0, &body);
        let schema = parse_usmap(&bytes).expect("schema parses");
        let names = package_names();
        let mut walker = ZenWalker::new(&schema, &names);
        assert!(
            walker
                .decode(&widget_payload_flag_live(), "Widget")
                .is_err()
        );
        // The unpoisoned schema decodes the same payload.
        let good = parse_usmap(&wrap_usmap(3, 0, &fixture_body(3))).expect("schema parses");
        let mut walker = ZenWalker::new(&good, &names);
        let decoded = walker
            .decode(&widget_payload_flag_live(), "Widget")
            .expect("widget decodes");
        assert_eq!(
            decoded.properties.as_array().expect("props")[3]["value"],
            json!(false)
        );
    }

    #[test]
    fn adversarial_absurd_array_count_is_refused() {
        let bytes = wrap_usmap(3, 0, &fixture_body(3));
        let schema = parse_usmap(&bytes).expect("schema");
        let names = package_names();
        let mut payload = widget_payload();
        // Tags count sits after frag(2) + mask(1) + nested
        // frag(2) + Count(4) = offset 9.
        payload[9..13].copy_from_slice(&2_000_000i32.to_le_bytes());
        let mut walker = ZenWalker::new(&schema, &names);
        let error = walker
            .decode(&payload, "Widget")
            .expect_err("absurd count must refuse");
        assert!(error.0.contains("array count"), "{error}");
    }

    #[test]
    fn adversarial_absent_class_is_refused() {
        let bytes = wrap_usmap(3, 0, &fixture_body(3));
        let schema = parse_usmap(&bytes).expect("schema");
        let names = package_names();
        let mut walker = ZenWalker::new(&schema, &names);
        assert!(walker.decode(&widget_payload(), "NoSuchClass").is_err());
    }

    // -------------------------------------------------------------
    // Native-struct family (FrameNumber / MovieSceneFrameRange /
    // MovieScene channels): schemas are built directly, payloads
    // are hand-laid in the engine's native serialization form.
    // -------------------------------------------------------------

    fn native_schema() -> UsmapSchema {
        fn def(super_name: Option<&str>, props: Vec<(u16, &str, PropType)>) -> StructDef {
            let prop_count = props.iter().map(|(slot, _, _)| slot + 1).max().unwrap_or(0);
            StructDef {
                super_name: super_name.map(str::to_string),
                prop_count,
                props: props
                    .into_iter()
                    .map(|(slot, name, ty)| {
                        (
                            slot,
                            PropDef {
                                name: name.to_string(),
                                ty,
                            },
                        )
                    })
                    .collect(),
            }
        }
        let mut structs: BTreeMap<String, StructDef> = BTreeMap::new();
        structs.insert(
            "FrameNumber".to_string(),
            def(None, vec![(0, "Value", PropType::Int)]),
        );
        structs.insert("MovieSceneFrameRange".to_string(), def(None, vec![]));
        structs.insert(
            "MovieSceneFloatChannel".to_string(),
            def(None, vec![(0, "PreInfinityExtrap", PropType::Byte)]),
        );
        structs.insert(
            "MovieSceneDoubleChannel".to_string(),
            def(None, vec![(0, "PreInfinityExtrap", PropType::Byte)]),
        );
        structs.insert(
            "Section".to_string(),
            def(
                None,
                vec![
                    (
                        0,
                        "Range",
                        PropType::Struct("MovieSceneFrameRange".to_string()),
                    ),
                    (1, "PreRoll", PropType::Struct("FrameNumber".to_string())),
                ],
            ),
        );
        structs.insert(
            "FloatSection".to_string(),
            def(
                None,
                vec![(
                    0,
                    "Channel",
                    PropType::Struct("MovieSceneFloatChannel".to_string()),
                )],
            ),
        );
        structs.insert(
            "DoubleSection".to_string(),
            def(
                None,
                vec![(
                    0,
                    "Channel",
                    PropType::Struct("MovieSceneDoubleChannel".to_string()),
                )],
            ),
        );
        UsmapSchema {
            version: 4,
            engine_version: None,
            names: Vec::new(),
            enums: BTreeMap::new(),
            structs,
        }
    }

    /// One stream fragment header covering `count` values at
    /// skip 0, marked last.
    fn frag(count: u16) -> [u8; 2] {
        ((count << 9) | 0x0100).to_le_bytes()
    }

    fn section_payload() -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&frag(2));
        // Range: (Exclusive 0, Inclusive 240000].
        payload.push(1);
        payload.extend_from_slice(&0i32.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(&240_000i32.to_le_bytes());
        // PreRoll: a bare frame number.
        payload.extend_from_slice(&(-7i32).to_le_bytes());
        payload
    }

    #[test]
    fn validation_native_frame_range_and_number_decode() {
        let schema = native_schema();
        let names = package_names();
        let mut walker = ZenWalker::new(&schema, &names);
        let decoded = walker
            .decode(&section_payload(), "Section")
            .expect("section decodes");
        assert_eq!(decoded.trailing_bytes, 0);
        let props = decoded.properties.as_array().expect("props");
        let range = &props[0]["value"];
        assert_eq!(range["struct"], json!("MovieSceneFrameRange"));
        let bounds = range["properties"].as_array().expect("bounds");
        assert_eq!(
            bounds[0]["value"]["properties"][0]["value"],
            json!("ERangeBoundTypes::Exclusive")
        );
        assert_eq!(bounds[0]["value"]["properties"][1]["value"], json!(0));
        assert_eq!(
            bounds[1]["value"]["properties"][0]["value"],
            json!("ERangeBoundTypes::Inclusive")
        );
        assert_eq!(bounds[1]["value"]["properties"][1]["value"], json!(240_000));
        // A native FrameNumber is a bare integer, not a struct.
        assert_eq!(props[1]["value"], json!(-7));
    }

    fn float_channel_payload() -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&frag(1));
        payload.push(4); // PreInfinityExtrap: Constant
        payload.push(4); // PostInfinityExtrap: Constant
        payload.extend_from_slice(&4i32.to_le_bytes()); // times element size
        payload.extend_from_slice(&2i32.to_le_bytes()); // times count
        payload.extend_from_slice(&0i32.to_le_bytes());
        payload.extend_from_slice(&28i32.to_le_bytes());
        payload.extend_from_slice(&28i32.to_le_bytes()); // values element size
        payload.extend_from_slice(&2i32.to_le_bytes()); // values count
        // Value 0: 0.5, tangents 1.5 / -2.5, weight 0.25, cubic.
        payload.extend_from_slice(&0.5f32.to_le_bytes());
        payload.extend_from_slice(&1.5f64.to_le_bytes());
        payload.extend_from_slice(&(-2.5f64).to_le_bytes());
        payload.extend_from_slice(&0.25f32.to_le_bytes());
        payload.extend_from_slice(&[2, 0, 0, 0]);
        // Value 1: 1.0, zero tangents, linear.
        payload.extend_from_slice(&1.0f32.to_le_bytes());
        payload.extend_from_slice(&0.0f64.to_le_bytes());
        payload.extend_from_slice(&0.0f64.to_le_bytes());
        payload.extend_from_slice(&0.0f32.to_le_bytes());
        payload.extend_from_slice(&[0, 0, 0, 0]);
        payload.extend_from_slice(&35.0f32.to_le_bytes()); // default
        payload.extend_from_slice(&1i32.to_le_bytes()); // has default
        payload.extend_from_slice(&24_000i32.to_le_bytes()); // tick numerator
        payload.extend_from_slice(&1i32.to_le_bytes()); // tick denominator
        payload.extend_from_slice(&1i32.to_le_bytes()); // one key handle
        payload.extend_from_slice(&7i32.to_le_bytes());
        payload.extend_from_slice(&28i32.to_le_bytes());
        payload
    }

    #[test]
    fn validation_native_float_channel_decodes() {
        let schema = native_schema();
        let names = package_names();
        let mut walker = ZenWalker::new(&schema, &names);
        let decoded = walker
            .decode(&float_channel_payload(), "FloatSection")
            .expect("float section decodes");
        assert_eq!(decoded.trailing_bytes, 0);
        let channel = &decoded.properties.as_array().expect("props")[0]["value"];
        assert_eq!(channel["struct"], json!("MovieSceneFloatChannel"));
        let rows = channel["properties"].as_array().expect("channel rows");
        let row = |name: &str| {
            rows.iter()
                .find(|row| row["name"] == json!(name))
                .map(|row| &row["value"])
                .expect("row present")
        };
        assert_eq!(row("PreInfinityExtrap"), &json!(4));
        assert_eq!(row("Times"), &json!([0, 28]));
        let values = row("Values").as_array().expect("values");
        assert_eq!(values.len(), 2);
        assert_eq!(values[0]["struct"], json!("MovieSceneFloatValue"));
        let vrows = values[0]["properties"].as_array().expect("value rows");
        assert_eq!(vrows[0]["value"], json!(0.5));
        let tangent = &vrows[1]["value"];
        assert_eq!(tangent["properties"][0]["value"], json!(1.5));
        assert_eq!(tangent["properties"][1]["value"], json!(-2.5));
        assert_eq!(tangent["properties"][2]["value"], json!(0.25));
        assert_eq!(vrows[2]["value"], json!(2)); // InterpMode: cubic
        assert_eq!(row("DefaultValue"), &json!(35.0));
        assert_eq!(row("bHasDefaultValue"), &json!(true));
        assert_eq!(
            row("TickResolution")["properties"][0]["value"],
            json!(24_000)
        );
        assert_eq!(row("KeyHandles"), &json!([{"frame": 28, "key_handle": 7}]));
    }

    #[test]
    fn validation_native_double_channel_empty_decodes() {
        let schema = native_schema();
        let names = package_names();
        let mut payload = Vec::new();
        payload.extend_from_slice(&frag(1));
        payload.push(4);
        payload.push(4);
        payload.extend_from_slice(&4i32.to_le_bytes());
        payload.extend_from_slice(&0i32.to_le_bytes()); // no times
        payload.extend_from_slice(&32i32.to_le_bytes()); // double value size
        payload.extend_from_slice(&0i32.to_le_bytes()); // no values
        payload.extend_from_slice(&(-1.25f64).to_le_bytes());
        payload.extend_from_slice(&0i32.to_le_bytes()); // no default
        payload.extend_from_slice(&60_000i32.to_le_bytes());
        payload.extend_from_slice(&1i32.to_le_bytes());
        payload.extend_from_slice(&0i32.to_le_bytes()); // no handles
        let mut walker = ZenWalker::new(&schema, &names);
        let decoded = walker
            .decode(&payload, "DoubleSection")
            .expect("double section decodes");
        assert_eq!(decoded.trailing_bytes, 0);
        let channel = &decoded.properties.as_array().expect("props")[0]["value"];
        let rows = channel["properties"].as_array().expect("channel rows");
        let default = rows
            .iter()
            .find(|row| row["name"] == json!("DefaultValue"))
            .expect("default row");
        assert_eq!(default["value"], json!(-1.25));
    }

    #[test]
    fn adversarial_native_range_bound_type_refused() {
        let schema = native_schema();
        let names = package_names();
        let mut payload = section_payload();
        payload[2] = 3; // bound type byte: not a range bound type
        let mut walker = ZenWalker::new(&schema, &names);
        let error = walker
            .decode(&payload, "Section")
            .expect_err("bad bound type must refuse");
        assert!(error.0.contains("bound type 3"), "{error}");
    }

    #[test]
    fn adversarial_native_channel_framing_refused() {
        let schema = native_schema();
        let names = package_names();
        // (byte offset in the channel payload, poison, message part)
        let cases: Vec<(usize, [u8; 4], &str)> = vec![
            (4, 8i32.to_le_bytes(), "times element size 8"),
            (24, 3i32.to_le_bytes(), "values for 2 times"),
            (20, 24i32.to_le_bytes(), "value element size 24"),
        ];
        for (offset, poison, part) in cases {
            let mut payload = float_channel_payload();
            payload[offset..offset + 4].copy_from_slice(&poison);
            let mut walker = ZenWalker::new(&schema, &names);
            let error = walker
                .decode(&payload, "FloatSection")
                .expect_err("poisoned framing must refuse");
            assert!(error.0.contains(part), "{error}");
        }
        // Default flag outside 0/1 (offset: frag 2 + head 2 + times
        // (4+4+8) + values (4+4+56) + default 4 = 88).
        let mut payload = float_channel_payload();
        payload[88..92].copy_from_slice(&2i32.to_le_bytes());
        let mut walker = ZenWalker::new(&schema, &names);
        let error = walker
            .decode(&payload, "FloatSection")
            .expect_err("bad default flag must refuse");
        assert!(error.0.contains("default flag 2"), "{error}");
        // Tick denominator zero (88 + 4 flag + 4 numerator = 96).
        let mut payload = float_channel_payload();
        payload[96..100].copy_from_slice(&0i32.to_le_bytes());
        let mut walker = ZenWalker::new(&schema, &names);
        let error = walker
            .decode(&payload, "FloatSection")
            .expect_err("zero tick denominator must refuse");
        assert!(error.0.contains("denominator 0"), "{error}");
        // Interp mode outside the rich-curve range (first value's
        // mode byte at frag 2 + head 2 + times 16 + values head 8
        // + value (4 + 8 + 8 + 4) = 52).
        let mut payload = float_channel_payload();
        payload[52] = 9;
        let mut walker = ZenWalker::new(&schema, &names);
        let error = walker
            .decode(&payload, "FloatSection")
            .expect_err("bad interp mode must refuse");
        assert!(error.0.contains("interp mode 9"), "{error}");
    }

    #[test]
    fn adversarial_native_channel_truncation_refused() {
        let schema = native_schema();
        let names = package_names();
        let payload = float_channel_payload();
        for cut in [3usize, 20, 40, 80, payload.len() - 1] {
            let mut walker = ZenWalker::new(&schema, &names);
            assert!(
                walker.decode(&payload[..cut], "FloatSection").is_err(),
                "truncation at {cut} must refuse"
            );
        }
        // A truncated frame range likewise refuses whole.
        let section = section_payload();
        let mut walker = ZenWalker::new(&schema, &names);
        assert!(walker.decode(&section[..6], "Section").is_err());
    }
    #[test]
    fn round_trip_reconciles_native_payloads() {
        // The native frame-range / frame-number section and
        // the float channel (with its key-handle map and
        // stored padding bytes) re-serialise byte-identically.
        let schema = native_schema();
        let names = package_names();
        let mut walker = ZenWalker::new(&schema, &names);
        let (_, report) = walker
            .round_trip(&section_payload(), "Section")
            .expect("section round-trips");
        assert!(report.matched, "{report:?}");
        let (_, report) = walker
            .round_trip(&float_channel_payload(), "FloatSection")
            .expect("channel round-trips");
        assert!(report.matched, "{report:?}");
    }
}

#[cfg(test)]
mod writer_tests {
    use super::*;

    fn sample_schema() -> UsmapSchema {
        let mut enums: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
        // Sparse values: the case version 0 cannot represent.
        enums.insert(
            "EFlags".to_string(),
            BTreeMap::from([
                (1u64, "One".to_string()),
                (4u64, "Four".to_string()),
                (8u64, "Eight".to_string()),
            ]),
        );
        let mut structs: BTreeMap<String, StructDef> = BTreeMap::new();
        let mut base_props: BTreeMap<u16, PropDef> = BTreeMap::new();
        base_props.insert(
            0,
            PropDef {
                name: "X".to_string(),
                ty: PropType::Double,
            },
        );
        structs.insert(
            "Base".to_string(),
            StructDef {
                super_name: None,
                prop_count: 1,
                props: base_props,
            },
        );
        let mut child_props: BTreeMap<u16, PropDef> = BTreeMap::new();
        // A three-element fixed array of one property:
        // slots 0..2 share (name, type).
        for slot in 0..3u16 {
            child_props.insert(
                slot,
                PropDef {
                    name: "Items".to_string(),
                    ty: PropType::Struct("Base".to_string()),
                },
            );
        }
        child_props.insert(
            3,
            PropDef {
                name: "Flags".to_string(),
                ty: PropType::Enum {
                    inner: Box::new(PropType::Byte),
                    enum_name: Some("EFlags".to_string()),
                },
            },
        );
        child_props.insert(
            4,
            PropDef {
                name: "Table".to_string(),
                ty: PropType::Map(
                    Box::new(PropType::Name),
                    Box::new(PropType::Array(Box::new(PropType::Float))),
                ),
            },
        );
        structs.insert(
            "Child".to_string(),
            StructDef {
                super_name: Some("Base".to_string()),
                prop_count: 5,
                props: child_props,
            },
        );
        UsmapSchema {
            version: 4,
            engine_version: None,
            names: Vec::new(),
            enums,
            structs,
        }
    }

    #[test]
    fn serialize_round_trips_through_parse() {
        let schema = sample_schema();
        let bytes = serialize_usmap(&schema).expect("serialize");
        let parsed = parse_usmap(&bytes).expect("parse back");
        assert_eq!(parsed.version, 4);
        assert_eq!(parsed.enums, schema.enums);
        assert_eq!(parsed.structs.len(), schema.structs.len());
        for (name, def) in &schema.structs {
            let back = parsed.structs.get(name).expect("struct survives");
            assert_eq!(back.super_name, def.super_name);
            assert_eq!(back.prop_count, def.prop_count);
            assert_eq!(back.props.len(), def.props.len());
            for (slot, prop) in &def.props {
                let back_prop = back.props.get(slot).expect("slot survives");
                assert_eq!(back_prop.name, prop.name);
                assert_eq!(back_prop.ty, prop.ty);
            }
        }
        // The flattened child is own slots then the base's.
        let flat = flatten(&parsed, "Child").expect("flatten");
        assert_eq!(flat.len(), 6);
    }

    #[test]
    fn serialize_is_deterministic() {
        let schema = sample_schema();
        let first = serialize_usmap(&schema).expect("serialize");
        let second = serialize_usmap(&schema).expect("serialize");
        assert_eq!(first, second);
    }

    /// Child payload, all six flattened slots zero: one
    /// fragment (skip 0, has-zero, last, 6 values), a
    /// one-byte mask of six set bits, then the 4-byte
    /// trailer corpus exports carry.
    fn child_zero_payload() -> Vec<u8> {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&0x0D80u16.to_le_bytes());
        payload.push(0x3F);
        payload.extend_from_slice(&[0; 4]);
        payload
    }

    #[test]
    fn walker_decodes_a_payload_against_the_written_schema() {
        let schema = sample_schema();
        let bytes = serialize_usmap(&schema).expect("serialize");
        let parsed = parse_usmap(&bytes).expect("parse back");
        let names = parsed.names.clone();
        let mut walker = ZenWalker::new(&parsed, &names);
        let decoded = walker
            .decode(&child_zero_payload(), "Child")
            .expect("zero payload decodes");
        assert_eq!(decoded.trailing_bytes, 4);
        let rows = decoded.properties.as_array().expect("rows");
        assert_eq!(rows.len(), 6);
        assert!(rows.iter().all(|row| row["zero"] == json!(true)));
        // Flags (slot 3) carrying the sparse enum value 4
        // renders through the written enum table.
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&0x0D80u16.to_le_bytes());
        payload.push(0x37); // slots 0,1,2,4,5 zero; slot 3 nonzero
        payload.push(4); // Flags = EFlags::Four
        payload.extend_from_slice(&[0; 4]);
        let decoded = walker.decode(&payload, "Child").expect("flags payload");
        let rows = decoded.properties.as_array().expect("rows");
        assert_eq!(rows[3]["name"], json!("Flags"));
        assert_eq!(rows[3]["value"], json!("EFlags::Four"));
    }

    #[test]
    fn round_trip_reconciles_the_widget_payloads() {
        // The zero payload and the enum-carrying payload
        // both re-serialise byte-identically, trailer
        // included.
        let schema = sample_schema();
        let bytes = serialize_usmap(&schema).expect("serialize");
        let parsed = parse_usmap(&bytes).expect("parse back");
        let names = parsed.names.clone();
        let mut walker = ZenWalker::new(&parsed, &names);
        let (_, report) = walker
            .round_trip(&child_zero_payload(), "Child")
            .expect("zero payload round-trips");
        assert!(report.matched, "{report:?}");
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&0x0D80u16.to_le_bytes());
        payload.push(0x37);
        payload.push(4);
        payload.extend_from_slice(&[0; 4]);
        let (_, report) = walker
            .round_trip(&payload, "Child")
            .expect("flags payload round-trips");
        assert!(report.matched, "{report:?}");
        assert_eq!(report.encoded_bytes, payload.len());
    }

    #[test]
    fn round_trip_preserves_a_noncanonical_bool_byte() {
        // A bool slot's stored byte is carried verbatim:
        // engines write bitfield-shared bytes whose value is
        // not the canonical 0/1, and the decode renders the
        // boolean while the encode restores the byte.
        let schema = UsmapSchema {
            version: 4,
            engine_version: None,
            names: vec!["Flag".to_string()],
            enums: BTreeMap::new(),
            structs: BTreeMap::from([(
                "Bools".to_string(),
                StructDef {
                    super_name: None,
                    prop_count: 1,
                    props: BTreeMap::from([(
                        0u16,
                        PropDef {
                            name: "Flag".to_string(),
                            ty: PropType::Bool,
                        },
                    )]),
                },
            )]),
        };
        let names = schema.names.clone();
        let mut walker = ZenWalker::new(&schema, &names);
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&0x0300u16.to_le_bytes());
        payload.push(0x03);
        let (decoded, report) = walker
            .round_trip(&payload, "Bools")
            .expect("bool payload round-trips");
        assert!(report.matched, "{report:?}");
        assert_eq!(decoded.properties[0]["value"], json!(true));
    }

    #[test]
    fn round_trip_reconciles_a_native_vector_slot() {
        // A Struct("Vector") slot decodes to the unnamed
        // Floats native; the encode accepts it under the
        // schema name validated by the layout length.
        let schema = UsmapSchema {
            version: 4,
            engine_version: None,
            names: vec!["Loc".to_string()],
            enums: BTreeMap::new(),
            structs: BTreeMap::from([(
                "Vecs".to_string(),
                StructDef {
                    super_name: None,
                    prop_count: 1,
                    props: BTreeMap::from([(
                        0u16,
                        PropDef {
                            name: "Loc".to_string(),
                            ty: PropType::Struct("Vector".to_string()),
                        },
                    )]),
                },
            )]),
        };
        let names = schema.names.clone();
        let mut walker = ZenWalker::new(&schema, &names);
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&0x0300u16.to_le_bytes());
        for component in [1.5f64, -2.25, 3.0] {
            payload.extend_from_slice(&component.to_le_bytes());
        }
        let (_, report) = walker
            .round_trip(&payload, "Vecs")
            .expect("vector payload round-trips");
        assert!(report.matched, "{report:?}");
    }

    #[test]
    fn round_trip_reconciles_a_map_payload_with_removed_pairs() {
        // Slot 4 (Table: Map<Name, Array<Float>>) carries a
        // removed pair and a live pair; the removed elements
        // are retained by the typed decode, so the payload
        // re-serialises byte-identically. A truncated
        // payload refuses the reconciliation outright.
        let schema = sample_schema();
        let bytes = serialize_usmap(&schema).expect("serialize");
        let parsed = parse_usmap(&bytes).expect("parse back");
        let names = vec!["KeyName".to_string()];
        let mut walker = ZenWalker::new(&parsed, &names);
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&0x0D80u16.to_le_bytes());
        payload.push(0x2F); // only slot 4 nonzero
        payload.extend_from_slice(&1i32.to_le_bytes()); // one removed pair
        payload.extend_from_slice(&0u32.to_le_bytes()); // removed key: name 0
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0i32.to_le_bytes()); // removed value: empty array
        payload.extend_from_slice(&1i32.to_le_bytes()); // one live pair
        payload.extend_from_slice(&0u32.to_le_bytes()); // live key: name 0
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&2i32.to_le_bytes()); // two floats
        payload.extend_from_slice(&1.5f32.to_le_bytes());
        payload.extend_from_slice(&(-0.25f32).to_le_bytes());
        payload.extend_from_slice(&[0; 4]); // trailer
        let (_, report) = walker
            .round_trip(&payload, "Child")
            .expect("map payload round-trips");
        assert!(report.matched, "{report:?}");
        assert!(walker.round_trip(&payload[..payload.len() - 6], "Child").is_err());
        // The plain decode renders the live pair and drops
        // nothing it claims: one row per slot, Table present.
        let decoded = walker.decode(&payload, "Child").expect("decode");
        let rows = decoded.properties.as_array().expect("rows");
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[4]["name"], json!("Table"));
    }

    #[test]
    fn walker_refuses_payloads_that_disagree_with_the_schema() {
        // Adversarial controls: the Child payload names
        // six slots, so decoding it as the one-slot Base
        // refuses; a truncated payload refuses outright.
        // Never a partial decode.
        let schema = sample_schema();
        let bytes = serialize_usmap(&schema).expect("serialize");
        let parsed = parse_usmap(&bytes).expect("parse back");
        let names = parsed.names.clone();
        let mut walker = ZenWalker::new(&parsed, &names);
        assert!(walker.decode(&child_zero_payload(), "Base").is_err());
        let truncated = &child_zero_payload()[..2];
        assert!(walker.decode(truncated, "Child").is_err());
    }
}
