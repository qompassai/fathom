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

    /// UE `FString`: i32 length (negative = UTF-16LE units),
    /// the stored bytes include a trailing null, which is
    /// dropped. Mirrors the proven reader exactly.
    fn fstring(&mut self) -> SResult<String> {
        let count = self.i32()?;
        if count == 0 {
            return Ok(String::new());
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
            return Ok(String::from_utf16_lossy(&wide));
        }
        let raw = self.take(count as usize)?;
        let body = raw.get(..raw.len().saturating_sub(1)).unwrap_or(&[]);
        Ok(String::from_utf8_lossy(body).into_owned())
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
        let mut cursor = Reader::new(payload);
        let properties = self.walk_struct(&mut cursor, class, 0)?;
        Ok(DecodedStream {
            properties,
            trailing_bytes: payload.len() - cursor.pos,
        })
    }

    /// Read one `FMappedName` against the package name map.
    fn mapped_name(&self, cursor: &mut Reader<'_>) -> SResult<String> {
        let raw = cursor.u32()?;
        let number = cursor.u32()?;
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

    /// Walk one unversioned property stream for `class`.
    fn walk_struct(&mut self, cursor: &mut Reader<'_>, class: &str, depth: u32) -> SResult<Value> {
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
        let mut out: Vec<Value> = Vec::new();
        let mut slot_index: usize = 0;
        let mut zero_index: usize = 0;
        for (skip, has_zero, value_num) in fragments {
            slot_index += usize::from(skip);
            for _ in 0..value_num {
                let prop = slots.get(slot_index).ok_or_else(|| {
                    serr(format!(
                        "slot {slot_index} beyond schema slots {} for {class}",
                        slots.len()
                    ))
                })?;
                let nonzero = if has_zero {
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
                        out.push(json!({"name": Value::Null, "value": Value::Null, "zero": true}));
                    }
                    Some(prop) => {
                        if nonzero {
                            let value = self.read_value(cursor, &prop.ty, depth)?;
                            out.push(json!({"name": prop.name, "value": value}));
                        } else {
                            out.push(
                                json!({"name": prop.name, "value": Value::Null, "zero": true}),
                            );
                        }
                    }
                }
                slot_index += 1;
            }
        }
        Ok(Value::Array(out))
    }

    /// Read a collection element count, bounded.
    fn count(&self, cursor: &mut Reader<'_>, what: &str) -> SResult<i32> {
        let count = cursor.i32()?;
        if !(0..=WALK_ELEMENTS_MAX).contains(&count) {
            return Err(serr(format!("{what} count {count} out of bounds")));
        }
        Ok(count)
    }

    /// Read one value of the given schema type.
    fn read_value(&mut self, cursor: &mut Reader<'_>, ty: &PropType, depth: u32) -> SResult<Value> {
        match ty {
            PropType::Byte => Ok(json!(cursor.u8()?)),
            PropType::Bool => Ok(json!(cursor.u8()? != 0)),
            PropType::Int => Ok(json!(cursor.i32()?)),
            PropType::Int8 => Ok(json!(cursor.i8()?)),
            PropType::Int16 => Ok(json!(cursor.i16()?)),
            PropType::Int64 => Ok(json!(cursor.i64()?)),
            PropType::UInt16 => Ok(json!(cursor.u16()?)),
            PropType::UInt32 => Ok(json!(cursor.u32()?)),
            PropType::UInt64 => Ok(json!(cursor.u64()?)),
            PropType::Float => Ok(fnum(f64::from(cursor.f32()?))),
            PropType::Double => Ok(fnum(cursor.f64()?)),
            PropType::Name => Ok(json!(self.mapped_name(cursor)?)),
            PropType::Object
            | PropType::Class
            | PropType::WeakObject
            | PropType::LazyObject
            | PropType::Interface
            | PropType::AssetObject => Ok(json!({"package_index": cursor.i32()?})),
            PropType::SoftObject | PropType::SoftClass => {
                let package = self.mapped_name(cursor)?;
                let asset = self.mapped_name(cursor)?;
                let sub_path = cursor.fstring()?;
                Ok(json!({"package": package, "asset": asset, "sub_path": sub_path}))
            }
            PropType::Str | PropType::Utf8Str | PropType::AnsiStr => Ok(json!(cursor.fstring()?)),
            PropType::Enum { inner, enum_name } => {
                let raw = self.read_value(cursor, inner, depth)?;
                Ok(render_enum(enum_name.as_deref(), &self.schema.enums, &raw))
            }
            PropType::Struct(name) => self.read_struct(cursor, name, depth),
            PropType::Array(inner) => {
                let count = self.count(cursor, "array")?;
                let mut items = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    items.push(self.read_value(cursor, inner, depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            PropType::Set(inner) => {
                let removed = self.count(cursor, "set removed")?;
                for _ in 0..removed {
                    self.read_value(cursor, inner, depth + 1)?;
                }
                let count = self.count(cursor, "set")?;
                let mut items = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    items.push(self.read_value(cursor, inner, depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            PropType::Map(key_ty, value_ty) => {
                let removed = self.count(cursor, "map removed")?;
                for _ in 0..removed {
                    self.read_value(cursor, key_ty, depth + 1)?;
                }
                let count = self.count(cursor, "map")?;
                let mut pairs = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let key = self.read_value(cursor, key_ty, depth + 1)?;
                    let value = self.read_value(cursor, value_ty, depth + 1)?;
                    pairs.push(json!({"key": key, "value": value}));
                }
                Ok(Value::Array(pairs))
            }
            PropType::Optional(inner) => {
                if cursor.u8()? == 0 {
                    Ok(Value::Null)
                } else {
                    self.read_value(cursor, inner, depth)
                }
            }
            PropType::Delegate | PropType::MulticastInlineDelegate => {
                let package_index = cursor.i32()?;
                let name = self.mapped_name(cursor)?;
                Ok(json!({"package_index": package_index, "name": name}))
            }
            PropType::MulticastDelegate => {
                let count = self.count(cursor, "delegate")?;
                let mut items = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let package_index = cursor.i32()?;
                    let name = self.mapped_name(cursor)?;
                    items.push(json!({"package_index": package_index, "name": name}));
                }
                Ok(Value::Array(items))
            }
            PropType::FieldPath => {
                let count = self.count(cursor, "field path")?;
                let mut path = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    path.push(json!(self.mapped_name(cursor)?));
                }
                let owner = cursor.i32()?;
                Ok(json!({"path": path, "owner": owner}))
            }
            PropType::Text => read_text(cursor),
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
    ) -> SResult<Value> {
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
            fnum(cursor.f64()?)
        } else {
            fnum(f64::from(cursor.f32()?))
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
            handles.push(json!({"frame": frame, "key_handle": handle}));
        }
        Ok(json!({
            "struct": name,
            "properties": [
                {"name": "PreInfinityExtrap", "value": pre},
                {"name": "PostInfinityExtrap", "value": post},
                {"name": "Times", "value": times},
                {"name": "Values", "value": values},
                {"name": "DefaultValue", "value": default},
                {"name": "bHasDefaultValue", "value": has_default},
                {"name": "KeyHandles", "value": handles},
                {"name": "TickResolution", "value": {
                    "struct": "FrameRate",
                    "properties": [
                        {"name": "Numerator", "value": tick_num},
                        {"name": "Denominator", "value": tick_den},
                    ],
                }},
            ],
        }))
    }

    /// Read a struct value: a native layout when the struct
    /// is in the native table, else a nested stream.
    fn read_struct(&mut self, cursor: &mut Reader<'_>, name: &str, depth: u32) -> SResult<Value> {
        match name {
            // Native-serialised structs (the engine's
            // `WithSerializer` form): a bare binary layout,
            // never a nested unversioned stream. Each reader
            // validates its framing and refuses by name.
            "FrameNumber" => Ok(json!(cursor.i32()?)),
            "MovieSceneFrameRange" => read_frame_range(cursor),
            "MovieSceneFloatChannel" => self.read_channel(cursor, name, false),
            "MovieSceneDoubleChannel" => self.read_channel(cursor, name, true),
            "Vector" | "Rotator" => read_f64s(cursor, 3),
            "Vector2D" => read_f64s(cursor, 2),
            "Vector4" | "Quat" => read_f64s(cursor, 4),
            "LinearColor" => {
                let mut items = Vec::with_capacity(4);
                for _ in 0..4 {
                    items.push(fnum(f64::from(cursor.f32()?)));
                }
                Ok(Value::Array(items))
            }
            "Color" => {
                let raw = cursor.take(4)?;
                Ok(json!(raw.to_vec()))
            }
            "Guid" | "GUID" => {
                let raw = cursor.take(16)?;
                Ok(json!(
                    raw.iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                ))
            }
            "IntPoint" => Ok(json!([cursor.i32()?, cursor.i32()?])),
            "IntVector" => Ok(json!([cursor.i32()?, cursor.i32()?, cursor.i32()?])),
            "Box" => Ok(json!({
                "min": read_f64s(cursor, 3)?,
                "max": read_f64s(cursor, 3)?,
                "valid": cursor.u8()?,
            })),
            "Sphere" => Ok(json!({"center": read_f64s(cursor, 3)?, "r": fnum(cursor.f64()?) })),
            "Plane" => Ok(json!({"base": read_f64s(cursor, 3)?, "w": fnum(cursor.f64()?) })),
            _ => {
                let properties = self.walk_struct(cursor, name, depth + 1)?;
                Ok(json!({"struct": name, "properties": properties}))
            }
        }
    }
}

/// The empty flattened list (never indexed; `flat` errors
/// first for absent classes).
static EMPTY_FLAT: Vec<Option<PropDef>> = Vec::new();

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

/// One bound of a natively serialised frame range: a bound
/// type byte and a frame value (written for every bound
/// type, Open included, in this serialization).
fn read_frame_range_bound(cursor: &mut Reader<'_>) -> SResult<Value> {
    let kind = range_bound_type(cursor.u8()?)?;
    let value = cursor.i32()?;
    Ok(json!({
        "struct": "FrameNumberRangeBound",
        "properties": [
            {"name": "Type", "value": kind},
            {"name": "Value", "value": value},
        ],
    }))
}

/// Read a natively serialised `TRange<FFrameNumber>` (the
/// `MovieSceneFrameRange` struct, which carries no schema
/// slots): the lower bound, then the upper bound.
fn read_frame_range(cursor: &mut Reader<'_>) -> SResult<Value> {
    let lower = read_frame_range_bound(cursor)?;
    let upper = read_frame_range_bound(cursor)?;
    Ok(json!({
        "struct": "MovieSceneFrameRange",
        "properties": [
            {"name": "LowerBound", "value": lower},
            {"name": "UpperBound", "value": upper},
        ],
    }))
}

/// Read one natively serialised channel value (a float or
/// double key): the key value, then the shared 24-byte
/// tangent block (arrive/leave tangents as f64, the arrive
/// tangent weight as f32, and the interp / tangent /
/// tangent-weight mode bytes plus a padding byte).
fn read_channel_value(cursor: &mut Reader<'_>, double: bool) -> SResult<Value> {
    let value = if double {
        fnum(cursor.f64()?)
    } else {
        fnum(f64::from(cursor.f32()?))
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
    let _padding = cursor.u8()?;
    let struct_name = if double {
        "MovieSceneDoubleValue"
    } else {
        "MovieSceneFloatValue"
    };
    Ok(json!({
        "struct": struct_name,
        "properties": [
            {"name": "Value", "value": value},
            {"name": "Tangent", "value": {
                "struct": "MovieSceneTangentData",
                "properties": [
                    {"name": "ArriveTangent", "value": fnum(arrive)},
                    {"name": "LeaveTangent", "value": fnum(leave)},
                    {"name": "ArriveTangentWeight", "value": fnum(f64::from(arrive_weight))},
                    {"name": "TangentWeightMode", "value": weight_mode},
                ],
            }},
            {"name": "InterpMode", "value": interp_mode},
            {"name": "TangentMode", "value": tangent_mode},
        ],
    }))
}

/// Read `count` f64 values as a JSON array.
fn read_f64s(cursor: &mut Reader<'_>, count: usize) -> SResult<Value> {
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(fnum(cursor.f64()?));
    }
    Ok(Value::Array(items))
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

/// Read an `FText` value; unsupported history kinds are a
/// named refusal, never a guess.
fn read_text(cursor: &mut Reader<'_>) -> SResult<Value> {
    let flags = cursor.u8()?;
    let history = cursor.i8()?;
    match history {
        0 => {
            let namespace = cursor.fstring()?;
            let key = cursor.fstring()?;
            let source = cursor.fstring()?;
            Ok(json!({"namespace": namespace, "key": key, "source": source}))
        }
        -1 => Ok(json!({"flags": flags})),
        17 => {
            let table = cursor.u64()?;
            let key = cursor.fstring()?;
            Ok(json!({"table": table, "key": key}))
        }
        other => Err(serr(format!("text history {other} unsupported"))),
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
