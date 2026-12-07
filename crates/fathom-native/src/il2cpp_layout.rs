//! IL2CPP layout source for the `unity_expand` rung.
//!
//! The Mono path of `unity_expand` derives serialized field
//! layouts from the ECMA-335 schemas of a title's `Managed`
//! assemblies. An IL2CPP title ships no managed assemblies:
//! it ships a native binary (`GameAssembly.dll`) and a
//! `global-metadata.dat`. This module synthesizes the same
//! `AssemblySchema` values the Mono path feeds the layout
//! builder, from those two artefacts, so the expand rung
//! consumes both uniformly:
//!
//! - type definitions, field names and ranges, generic
//!   parameter positions, custom-attribute data ranges and
//!   attribute blobs come from `global-metadata.dat`;
//! - field attribute flags (visibility, `static`, `literal`,
//!   `NotSerialized`) and field/parent type structure come
//!   from the binary's `Il2CppType` table, located through
//!   its metadata registration — the metadata file alone
//!   indexes that table but does not carry its contents;
//! - ECMA-335 signature blobs and `TypeRef`/`TypeSpec` rows
//!   are synthesized per assembly image, so token resolution
//!   inside the layout builder works exactly as it does for
//!   a Mono title.
//!
//! Support bounds (named, fail-closed): metadata versions
//! 29, 31 and 39. Versions 29 and 31 share 88-byte type
//! definitions, 12-byte field definitions, 16-byte generic
//! parameters and 40-byte image definitions, and differ in
//! the method definition record, 32 bytes at version 29
//! and 36 at version 31 (the shape Unity 6000 writes,
//! proven by originals #261). Version 39 (Unity 6000.3)
//! packs the header entries into (offset, size, count)
//! triples and the records into 16-bit type indices:
//! 76-byte type definitions, 30-byte method definitions,
//! 10-byte field definitions, 14-byte generic parameters
//! and 36-byte image definitions, with an enum's parent
//! slot carrying its underlying type (normalized to
//! System.Enum at parse; proven by originals #273). All
//! three store custom attributes as data ranges plus
//! blobs. Other metadata versions refuse by name. The binary side reads PE
//! (Windows) images; ELF or Mach-O binaries refuse by
//! name. Nothing here is title-specific: the registration
//! is found by a scan that validates itself against the
//! metadata's own counts and type indices, and a candidate
//! that does not validate is not used.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use fathom_managed::schema::{AssemblySchema, FieldSchema, TypeDefSchema, TypeRefSchema};

/// ECMA-335 table ids, as used by the schema's token and
/// attribute maps.
const TABLE_TYPE_REF: usize = 1;
const TABLE_TYPE_DEF: usize = 2;
const TABLE_FIELD: usize = 4;
const TABLE_TYPE_SPEC: usize = 27;

/// Metadata record sizes (bytes). The attribute range
/// (8) and generic container (16) records are shared by
/// every supported version; the rest are per-version:
/// type definitions 88 bytes at versions 29/31 and 76 at
/// version 39, method definitions 32 (29), 36 (31) and 30
/// (39), field definitions 12 and 10, generic parameters
/// 16 and 14, image definitions 40 and 36.
const TYPE_DEF_SIZE: usize = 88;
const TYPE_DEF_SIZE_V39: usize = 76;
const METHOD_DEF_SIZE: usize = 32;
const METHOD_DEF_SIZE_V31: usize = 36;
const METHOD_DEF_SIZE_V39: usize = 30;
const FIELD_DEF_SIZE: usize = 12;
const FIELD_DEF_SIZE_V39: usize = 10;
const GENERIC_CONTAINER_SIZE: usize = 16;
const GENERIC_PARAM_SIZE: usize = 16;
const GENERIC_PARAM_SIZE_V39: usize = 14;
const IMAGE_DEF_SIZE: usize = 40;
const IMAGE_DEF_SIZE_V39: usize = 36;
const ATTR_RANGE_SIZE: usize = 8;

/// `Il2CppType` kinds (the binary's type enumeration).
const KIND_VOID: u8 = 0x01;
const KIND_BOOLEAN: u8 = 0x02;
const KIND_CHAR: u8 = 0x03;
const KIND_I1: u8 = 0x04;
const KIND_U1: u8 = 0x05;
const KIND_I2: u8 = 0x06;
const KIND_U2: u8 = 0x07;
const KIND_I4: u8 = 0x08;
const KIND_U4: u8 = 0x09;
const KIND_I8: u8 = 0x0A;
const KIND_U8: u8 = 0x0B;
const KIND_R4: u8 = 0x0C;
const KIND_R8: u8 = 0x0D;
const KIND_STRING: u8 = 0x0E;
const KIND_PTR: u8 = 0x0F;
const KIND_BYREF: u8 = 0x10;
const KIND_VALUETYPE: u8 = 0x11;
const KIND_CLASS: u8 = 0x12;
const KIND_VAR: u8 = 0x13;
const KIND_ARRAY: u8 = 0x14;
const KIND_GENERICINST: u8 = 0x15;
const KIND_I: u8 = 0x18;
const KIND_U: u8 = 0x19;
const KIND_OBJECT: u8 = 0x1C;
const KIND_SZARRAY: u8 = 0x1D;
const KIND_MVAR: u8 = 0x1E;

/// Field attribute bits the layout builder's serialized
/// check reads through the synthesized flags (the binary's
/// `Il2CppType.attrs` for a field's type entry carries the
/// ECMA-335 field attributes verbatim).
const FIELD_STATIC: u16 = 0x0010;
const FIELD_LITERAL: u16 = 0x0040;
const FIELD_NOT_SERIALIZED: u16 = 0x0080;

/// Type attribute bits read here: layout mask + explicit
/// layout (the synthesized schema carries the metadata's
/// flags word verbatim for the rest).
const TYPE_LAYOUT_MASK: u32 = 0x18;
const TYPE_EXPLICIT_LAYOUT: u32 = 0x10;

/// The object header the runtime's instance field offsets
/// are relative to (16 bytes on the 64-bit targets this
/// source reads). Serialized explicit-layout offsets are
/// relative to the value, so the header comes off.
const INSTANCE_HEADER_SIZE: i64 = 16;

/// Deepest type nesting the signature synthesizer follows
/// before naming the field unencodable.
const TYPE_DEPTH_MAX: usize = 32;

// ----------------------------------------------------------------
// global-metadata.dat (versions 29, 31 and 39)
// ----------------------------------------------------------------

#[derive(Clone, Copy)]
struct Section {
    offset: usize,
    size: usize,
}

struct TypeDefRec {
    name: String,
    namespace: String,
    byval_type: i32,
    parent_type: i32,
    flags: u32,
    field_start: i32,
    field_count: u16,
    method_start: i32,
    method_count: u16,
}

struct FieldRec {
    name: String,
    type_index: i32,
    token: u32,
}

struct MethodRec {
    declaring_type: i32,
}

struct GenericParamRec {
    num: u16,
}

struct ImageRec {
    name: String,
    type_start: i32,
    type_count: u32,
    attr_start: i32,
    attr_count: u32,
}

struct Metadata {
    type_defs: Vec<TypeDefRec>,
    fields: Vec<FieldRec>,
    methods: Vec<MethodRec>,
    generic_params: Vec<GenericParamRec>,
    images: Vec<ImageRec>,
    /// The attribute blob section's bytes.
    attr_data: Vec<u8>,
    /// (token, blob start offset into `attr_data`) pairs for
    /// the whole file; each image owns a contiguous slice.
    attr_ranges: Vec<(u32, u32)>,
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}

fn i32_at(bytes: &[u8], offset: usize) -> Option<i32> {
    u32_at(bytes, offset).map(|v| v as i32)
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes
        .get(offset..offset + 2)
        .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
}

fn i16_at(bytes: &[u8], offset: usize) -> Option<i16> {
    u16_at(bytes, offset).map(|v| v as i16)
}

fn parse_metadata(bytes: &[u8]) -> Result<Metadata, String> {
    if u32_at(bytes, 0) != Some(0xFAB1_1BAF) {
        return Err("metadata magic is not the IL2CPP metadata magic".to_string());
    }
    let version = u32_at(bytes, 4).ok_or("metadata truncated in header")?;
    // The supported versions share the section order, the
    // attribute range record and the generic container
    // record; the remaining record layouts are per-version
    // and selected here. Version 39 packs the type indices
    // into 16-bit fields and widens each header entry with
    // a record count.
    let v39 = match version {
        29 | 31 => false,
        39 => true,
        _ => {
            return Err(format!(
                "metadata version {version} layout is not a bounded layout this source \
                 reads (versions 29, 31 and 39: type definitions of {TYPE_DEF_SIZE} or \
                 {TYPE_DEF_SIZE_V39} bytes, method definitions of {METHOD_DEF_SIZE}, \
                 {METHOD_DEF_SIZE_V31} or {METHOD_DEF_SIZE_V39} bytes, field \
                 definitions of {FIELD_DEF_SIZE} or {FIELD_DEF_SIZE_V39} bytes)"
            ));
        }
    };
    let method_def_size = match version {
        29 => METHOD_DEF_SIZE,
        31 => METHOD_DEF_SIZE_V31,
        _ => METHOD_DEF_SIZE_V39,
    };
    let type_def_size = if v39 { TYPE_DEF_SIZE_V39 } else { TYPE_DEF_SIZE };
    let field_def_size = if v39 { FIELD_DEF_SIZE_V39 } else { FIELD_DEF_SIZE };
    let generic_param_size = if v39 {
        GENERIC_PARAM_SIZE_V39
    } else {
        GENERIC_PARAM_SIZE
    };
    let image_def_size = if v39 { IMAGE_DEF_SIZE_V39 } else { IMAGE_DEF_SIZE };
    // The supported versions' header is 31 section entries
    // after the magic and version words: (offset, size)
    // pairs at versions 29 and 31, (offset, size, count)
    // triples at version 39. Only the sections this source
    // reads are named.
    let header_entry = if v39 { 12 } else { 8 };
    let section = |index: usize| -> Result<Section, String> {
        let at = 8 + index * header_entry;
        Ok(Section {
            offset: u32_at(bytes, at).ok_or("metadata truncated in header")? as usize,
            size: u32_at(bytes, at + 4).ok_or("metadata truncated in header")? as usize,
        })
    };
    let strings = section(2)?;
    let methods_sec = section(5)?;
    let fields_sec = section(11)?;
    let generic_params_sec = section(12)?;
    let generic_containers_sec = section(14)?;
    let type_defs_sec = section(19)?;
    let images_sec = section(20)?;
    let attr_data_sec = section(24)?;
    let attr_ranges_sec = section(25)?;
    for (name, sec, record) in [
        ("method definitions", methods_sec, method_def_size),
        ("field definitions", fields_sec, field_def_size),
        ("generic parameters", generic_params_sec, generic_param_size),
        ("type definitions", type_defs_sec, type_def_size),
        ("image definitions", images_sec, image_def_size),
        ("attribute data ranges", attr_ranges_sec, ATTR_RANGE_SIZE),
    ] {
        if sec.size % record != 0 {
            return Err(format!(
                "metadata version {version} layout is not the bounded layout this \
                 source reads ({name} section of {} bytes is not a whole number of \
                 {record}-byte records)",
                sec.size
            ));
        }
        if sec.offset + sec.size > bytes.len() {
            return Err(format!("metadata {name} section overruns the file"));
        }
    }
    let string_at = |index: u32| -> String {
        let start = strings.offset + index as usize;
        if start >= bytes.len() {
            return String::new();
        }
        let end = bytes[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| start + p)
            .unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[start..end]).into_owned()
    };
    let mut type_defs = Vec::with_capacity(type_defs_sec.size / type_def_size);
    // Version 39's bitfield words, kept beside the records
    // for the enum normalization below (empty otherwise).
    let mut type_bitfields: Vec<u32> = Vec::new();
    for i in 0..type_defs_sec.size / type_def_size {
        let at = type_defs_sec.offset + i * type_def_size;
        let get = |o: usize| i32_at(bytes, at + o).ok_or("metadata truncated in type definitions");
        if v39 {
            // The packed record: 16-bit by-value (+8) and
            // parent (+12) type indices, flags at +16, the
            // field/method starts at +20/+24 and their
            // counts at +56/+52. The declaring-type half
            // (+10), the generic container half (+14), the
            // remaining starts and the token (+72) are not
            // consumed.
            type_defs.push(TypeDefRec {
                name: string_at(
                    u32_at(bytes, at).ok_or("metadata truncated in type definitions")?,
                ),
                namespace: string_at(
                    u32_at(bytes, at + 4).ok_or("metadata truncated in type definitions")?,
                ),
                byval_type: i32::from(
                    u16_at(bytes, at + 8).ok_or("metadata truncated in type definitions")?,
                ),
                parent_type: i32::from(
                    i16_at(bytes, at + 12).ok_or("metadata truncated in type definitions")?,
                ),
                flags: u32_at(bytes, at + 16).ok_or("metadata truncated in type definitions")?,
                field_start: get(20)?,
                field_count: u16_at(bytes, at + 56)
                    .ok_or("metadata truncated in type definitions")?,
                method_start: get(24)?,
                method_count: u16_at(bytes, at + 52)
                    .ok_or("metadata truncated in type definitions")?,
            });
            type_bitfields
                .push(u32_at(bytes, at + 68).ok_or("metadata truncated in type definitions")?);
            continue;
        }
        type_defs.push(TypeDefRec {
            name: string_at(u32_at(bytes, at).ok_or("metadata truncated in type definitions")?),
            namespace: string_at(
                u32_at(bytes, at + 4).ok_or("metadata truncated in type definitions")?,
            ),
            byval_type: get(8)?,
            parent_type: get(16)?,
            flags: u32_at(bytes, at + 28).ok_or("metadata truncated in type definitions")?,
            field_start: get(32)?,
            field_count: u16_at(bytes, at + 68).ok_or("metadata truncated in type definitions")?,
            method_start: get(36)?,
            method_count: u16_at(bytes, at + 64).ok_or("metadata truncated in type definitions")?,
            // The record's bitfield word (+80) and token
            // (+84) are not consumed: value-type-ness is
            // derived from the type's place in the chain,
            // exactly as the Mono path derives it.
        });
    }
    if v39 {
        // Version 39 stores an enum's underlying type in
        // its parent slot; the bitfield word's is-enum bit
        // (bit 1) says which types are enums. The layout
        // builder keys its enum detection on the base type
        // being System.Enum — the value versions 29 and 31
        // store in the slot directly — so an enum's parent
        // is normalized to System.Enum's by-value index,
        // found by name in this same metadata. An enum in
        // a file with no System.Enum keeps the stored slot.
        const TYPE_BITFIELD_IS_ENUM: u32 = 0x2;
        if let Some(enum_def) = type_defs
            .iter()
            .find(|def| def.name == "Enum" && def.namespace == "System")
        {
            let enum_byval = enum_def.byval_type;
            for (def, bitfield) in type_defs.iter_mut().zip(&type_bitfields) {
                if bitfield & TYPE_BITFIELD_IS_ENUM != 0 {
                    def.parent_type = enum_byval;
                }
            }
        }
    }
    let mut fields = Vec::with_capacity(fields_sec.size / field_def_size);
    for i in 0..fields_sec.size / field_def_size {
        let at = fields_sec.offset + i * field_def_size;
        if v39 {
            // The packed record: a 16-bit type index at
            // +4 with the token following it at +6.
            fields.push(FieldRec {
                name: string_at(
                    u32_at(bytes, at).ok_or("metadata truncated in field definitions")?,
                ),
                type_index: i32::from(
                    u16_at(bytes, at + 4).ok_or("metadata truncated in field definitions")?,
                ),
                token: u32_at(bytes, at + 6).ok_or("metadata truncated in field definitions")?,
            });
            continue;
        }
        fields.push(FieldRec {
            name: string_at(u32_at(bytes, at).ok_or("metadata truncated in field definitions")?),
            type_index: i32_at(bytes, at + 4).ok_or("metadata truncated in field definitions")?,
            token: u32_at(bytes, at + 8).ok_or("metadata truncated in field definitions")?,
        });
    }
    let mut methods = Vec::with_capacity(methods_sec.size / method_def_size);
    for i in 0..methods_sec.size / method_def_size {
        let at = methods_sec.offset + i * method_def_size;
        methods.push(MethodRec {
            // Only the declaring type is consumed. At
            // version 39 it is a 16-bit index at +4.
            declaring_type: if v39 {
                i32::from(
                    u16_at(bytes, at + 4).ok_or("metadata truncated in method definitions")?,
                )
            } else {
                i32_at(bytes, at + 4).ok_or("metadata truncated in method definitions")?
            },
        });
    }
    // A generic parameter's signature index is its
    // position in its owner's parameter list. The stored
    // record carries a value in that slot that does not
    // always equal the position (an ObjectPool<T>'s sole
    // parameter reads 2 in game #15's metadata), so the
    // position is derived from the generic containers
    // table, whose ranges partition the parameter table
    // in owner order; the stored value is only a fallback
    // for a parameter no container claims.
    let param_count = generic_params_sec.size / generic_param_size;
    let mut positions: Vec<Option<u16>> = vec![None; param_count];
    if generic_containers_sec.size % GENERIC_CONTAINER_SIZE == 0
        && generic_containers_sec.offset + generic_containers_sec.size <= bytes.len()
    {
        for i in 0..generic_containers_sec.size / GENERIC_CONTAINER_SIZE {
            let at = generic_containers_sec.offset + i * GENERIC_CONTAINER_SIZE;
            let (Some(argc), Some(start)) = (i32_at(bytes, at + 4), i32_at(bytes, at + 12)) else {
                continue;
            };
            if argc < 0 || start < 0 {
                continue;
            }
            for k in 0..argc as usize {
                if let Some(slot) = positions.get_mut(start as usize + k)
                    && slot.is_none()
                {
                    *slot = u16::try_from(k).ok();
                }
            }
        }
    }
    let mut generic_params = Vec::with_capacity(param_count);
    for (i, position) in positions.into_iter().enumerate() {
        let at = generic_params_sec.offset + i * generic_param_size;
        let stored = u16_at(bytes, at + 10).ok_or("metadata truncated in generic parameters")?;
        generic_params.push(GenericParamRec {
            num: position.unwrap_or(stored),
        });
    }
    let mut images = Vec::with_capacity(images_sec.size / image_def_size);
    for i in 0..images_sec.size / image_def_size {
        let at = images_sec.offset + i * image_def_size;
        let get = |o: usize| i32_at(bytes, at + o).ok_or("metadata truncated in image definitions");
        if v39 {
            // The packed record: a 16-bit type range at
            // +8/+10 and the attribute range at +28/+32.
            images.push(ImageRec {
                name: string_at(
                    u32_at(bytes, at).ok_or("metadata truncated in image definitions")?,
                ),
                type_start: i32::from(
                    u16_at(bytes, at + 8).ok_or("metadata truncated in image definitions")?,
                ),
                type_count: u32::from(
                    u16_at(bytes, at + 10).ok_or("metadata truncated in image definitions")?,
                ),
                attr_start: get(28)?,
                attr_count: u32_at(bytes, at + 32)
                    .ok_or("metadata truncated in image definitions")?,
            });
            continue;
        }
        images.push(ImageRec {
            name: string_at(u32_at(bytes, at).ok_or("metadata truncated in image definitions")?),
            type_start: get(8)?,
            type_count: u32_at(bytes, at + 12).ok_or("metadata truncated in image definitions")?,
            attr_start: get(32)?,
            attr_count: u32_at(bytes, at + 36).ok_or("metadata truncated in image definitions")?,
        });
    }
    let attr_data = bytes
        .get(attr_data_sec.offset..attr_data_sec.offset + attr_data_sec.size)
        .ok_or("metadata attribute data section overruns the file")?
        .to_vec();
    let mut attr_ranges = Vec::with_capacity(attr_ranges_sec.size / ATTR_RANGE_SIZE);
    for i in 0..attr_ranges_sec.size / ATTR_RANGE_SIZE {
        let at = attr_ranges_sec.offset + i * ATTR_RANGE_SIZE;
        attr_ranges.push((
            u32_at(bytes, at).ok_or("metadata truncated in attribute data ranges")?,
            u32_at(bytes, at + 4).ok_or("metadata truncated in attribute data ranges")?,
        ));
    }
    Ok(Metadata {
        type_defs,
        fields,
        methods,
        generic_params,
        images,
        attr_data,
        attr_ranges,
    })
}

/// Unity's compressed unsigned integer (the attribute blob
/// format's count encoding): a leading byte below 0x80 is
/// the value; 0xF0 introduces a full little-endian u32;
/// 0xFE/0xFF are the two reserved near-maximum sentinels;
/// other high-bit patterns carry the value's high bits in
/// the leading byte with one or three following bytes.
fn read_unity_compressed_uint(bytes: &[u8], pos: usize) -> Option<(u32, usize)> {
    let b = *bytes.get(pos)?;
    if b < 0x80 {
        return Some((u32::from(b), 1));
    }
    if b == 0xF0 {
        return Some((u32_at(bytes, pos + 1)?, 5));
    }
    if b == 0xFF {
        return Some((u32::MAX, 1));
    }
    if b == 0xFE {
        return Some((u32::MAX - 1, 1));
    }
    if b & 0xC0 == 0xC0 {
        let b1 = *bytes.get(pos + 1)?;
        let b2 = *bytes.get(pos + 2)?;
        let b3 = *bytes.get(pos + 3)?;
        return Some((
            (u32::from(b & !0xC0) << 24)
                | (u32::from(b1) << 16)
                | (u32::from(b2) << 8)
                | u32::from(b3),
            4,
        ));
    }
    // Remaining case: 0x80 set, 0xC0 clear — one more byte.
    let b1 = *bytes.get(pos + 1)?;
    Some(((u32::from(b & !0x80) << 8) | u32::from(b1), 2))
}

/// The attribute type names one member's v29 blob carries,
/// in blob order. Only the blob's head is read — the
/// compressed attribute count followed by that many u32
/// constructor method indices; the constructor's declaring
/// type is the attribute class. The argument data after the
/// indices is never parsed: the layout builder needs the
/// attribute's identity, not its arguments. A blob whose
/// head does not parse yields no attributes (the member is
/// then treated as unattributed, never guessed).
fn blob_attribute_names(metadata: &Metadata, start: usize) -> Vec<String> {
    let data = &metadata.attr_data;
    let Some((count, used)) = read_unity_compressed_uint(data, start) else {
        return Vec::new();
    };
    if count > 64 {
        return Vec::new();
    }
    let mut names = Vec::new();
    let mut pos = start + used;
    for _ in 0..count {
        let Some(ctor) = u32_at(data, pos) else {
            return Vec::new();
        };
        pos += 4;
        let Some(method) = metadata.methods.get(ctor as usize) else {
            return Vec::new();
        };
        let Some(type_def) = metadata.type_defs.get(method.declaring_type as usize) else {
            return Vec::new();
        };
        if type_def.namespace.is_empty() {
            names.push(type_def.name.clone());
        } else {
            names.push(format!("{}.{}", type_def.namespace, type_def.name));
        }
    }
    names
}

// ----------------------------------------------------------------
// The native binary: PE sections, the metadata
// registration, and the Il2CppType table it points at.
// ----------------------------------------------------------------

struct PeSection {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: usize,
    raw_size: usize,
}

struct PeImage<'a> {
    bytes: &'a [u8],
    image_base: u64,
    sections: Vec<PeSection>,
}

impl<'a> PeImage<'a> {
    fn parse(bytes: &'a [u8]) -> Result<PeImage<'a>, String> {
        if bytes.get(0..2) != Some(b"MZ") {
            return Err(
                "binary is not a PE image (no MZ signature); the IL2CPP layout source \
                 reads PE binaries, ELF and Mach-O binaries are outside its bounds"
                    .to_string(),
            );
        }
        let pe_at = u32_at(bytes, 0x3C).ok_or("binary truncated in DOS header")? as usize;
        if bytes.get(pe_at..pe_at + 4) != Some(b"PE\0\0") {
            return Err("binary has no PE signature".to_string());
        }
        let section_count =
            u16_at(bytes, pe_at + 6).ok_or("binary truncated in PE header")? as usize;
        let optional_size =
            u16_at(bytes, pe_at + 20).ok_or("binary truncated in PE header")? as usize;
        // PE32+ optional header: the image base is a u64 at
        // offset 24 of the optional header.
        if u16_at(bytes, pe_at + 24) != Some(0x20B) {
            return Err("binary is not a PE32+ image".to_string());
        }
        let image_base = bytes
            .get(pe_at + 24 + 24..pe_at + 24 + 32)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
            .ok_or("binary truncated in optional header")?;
        let mut sections = Vec::with_capacity(section_count);
        let table_at = pe_at + 24 + optional_size;
        for i in 0..section_count {
            let at = table_at + i * 40;
            let get = |o: usize| u32_at(bytes, at + o).ok_or("binary truncated in section table");
            sections.push(PeSection {
                virtual_size: get(8)?,
                virtual_address: get(12)?,
                raw_size: get(16)? as usize,
                raw_offset: get(20)? as usize,
            });
        }
        Ok(PeImage {
            bytes,
            image_base,
            sections,
        })
    }

    fn va_to_offset(&self, va: u64) -> Option<usize> {
        let rva = va.checked_sub(self.image_base)?;
        let rva = u32::try_from(rva).ok()?;
        for section in &self.sections {
            let span = section.virtual_size.max(section.raw_size as u32);
            if section.virtual_address <= rva && rva < section.virtual_address + span {
                return Some(section.raw_offset + (rva - section.virtual_address) as usize);
            }
        }
        None
    }

    fn u32_at_va(&self, va: u64) -> Option<u32> {
        u32_at(self.bytes, self.va_to_offset(va)?)
    }

    fn i32_at_va(&self, va: u64) -> Option<i32> {
        self.u32_at_va(va).map(|v| v as i32)
    }

    fn u64_at_va(&self, va: u64) -> Option<u64> {
        let offset = self.va_to_offset(va)?;
        self.bytes
            .get(offset..offset + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }
}

/// The pieces of the metadata registration the layout
/// source reads. Virtual addresses, as stored.
struct Registration {
    types_count: u32,
    types_va: u64,
    field_offsets_va: u64,
    type_sizes_va: u64,
}

/// Field offsets of the registration struct at metadata
/// versions 29 and 31 (64-bit): (count, pointer) pairs for
/// generic classes, generic instances, the generic method
/// table, the type table, method specs, per-type field
/// offsets and per-type definition sizes, then the metadata
/// usages. The scan below validates every candidate against
/// the metadata itself, so a binary whose registration
/// layout departs from these offsets is refused by name,
/// never misread.
const REG_TYPES_COUNT: usize = 48;
const REG_TYPES: usize = 56;
const REG_FIELD_OFFSETS_COUNT: usize = 80;
const REG_FIELD_OFFSETS: usize = 88;
const REG_TYPE_SIZES_COUNT: usize = 96;
const REG_TYPE_SIZES: usize = 104;

/// Find the metadata registration in the binary. The scan
/// anchors on the adjacent (fieldOffsetsCount,
/// typeDefinitionsSizesCount) pair — both equal the
/// metadata's type definition count — and then validates
/// the whole candidate against the metadata: the type
/// table's by-value entries must round-trip a sample of
/// type definitions, and the size/offset arrays must
/// resolve inside the image. A candidate that does not
/// validate is not a registration, however count-shaped it
/// looks.
fn find_registration(pe: &PeImage, metadata: &Metadata) -> Result<Registration, String> {
    let type_count = metadata.type_defs.len() as u32;
    let needle = type_count.to_le_bytes();
    let mut search_from = 0usize;
    while let Some(found) = find_subslice(pe.bytes, &needle, search_from) {
        search_from = found + 1;
        // `found` is a candidate fieldOffsetsCount; the
        // sizes count follows one pointer later.
        if u32_at(pe.bytes, found + 16) != Some(type_count) {
            continue;
        }
        let Some(base) = found.checked_sub(REG_FIELD_OFFSETS_COUNT) else {
            continue;
        };
        if let Some(registration) = validate_registration(pe, metadata, base) {
            return Ok(registration);
        }
    }
    Err(
        "metadata registration not found in the binary (no candidate validated against \
         the metadata's type table)"
            .to_string(),
    )
}

fn find_subslice(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= haystack.len() || needle.is_empty() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

fn validate_registration(pe: &PeImage, metadata: &Metadata, base: usize) -> Option<Registration> {
    let type_count = metadata.type_defs.len() as u32;
    let types_count = u32_at(pe.bytes, base + REG_TYPES_COUNT)?;
    if !(type_count..=4_000_000).contains(&types_count) {
        return None;
    }
    let types_va = pe_u64(pe.bytes, base + REG_TYPES)?;
    let field_offsets_va = pe_u64(pe.bytes, base + REG_FIELD_OFFSETS)?;
    let type_sizes_va = pe_u64(pe.bytes, base + REG_TYPE_SIZES)?;
    if u32_at(pe.bytes, base + REG_FIELD_OFFSETS_COUNT) != Some(type_count)
        || u32_at(pe.bytes, base + REG_TYPE_SIZES_COUNT) != Some(type_count)
    {
        return None;
    }
    let registration = Registration {
        types_count,
        types_va,
        field_offsets_va,
        type_sizes_va,
    };
    let binary = Binary {
        pe,
        registration: &registration,
    };
    // The size and offset arrays' entries must resolve
    // inside the image and carry bounded sizes. (Instance
    // sizes legitimately run from 0 — a type with no
    // instance form — upward; the bound is a sanity cap,
    // not a plausibility guess.)
    for i in (0..metadata.type_defs.len()).step_by(997) {
        let sizes_va = binary.u64_at_array(registration.type_sizes_va, i as u32)?;
        let instance_size = pe.u32_at_va(sizes_va)?;
        if instance_size > 1 << 26 {
            return None;
        }
        // A type with no fields has a null field-offsets
        // entry; a type with fields must resolve inside
        // the image.
        let offsets_va = binary.u64_at_array(registration.field_offsets_va, i as u32)?;
        if metadata.type_defs[i].field_count == 0 {
            if offsets_va != 0 && pe.va_to_offset(offsets_va).is_none() {
                return None;
            }
        } else if pe.va_to_offset(offsets_va).is_none() {
            return None;
        }
    }
    // The by-value type entry of a type definition points
    // at an Il2CppType whose data word is the definition's
    // own index. Sample across the table.
    let total = metadata.type_defs.len();
    let mut checked = 0usize;
    let mut valid = 0usize;
    for i in (0..total).step_by((total / 64).max(1)) {
        let byval = metadata.type_defs[i].byval_type;
        if byval < 0 {
            continue;
        }
        checked += 1;
        if let Ok(raw) = binary.type_at_index(byval)
            && raw.data as u32 as usize == i
        {
            valid += 1;
        }
    }
    if checked == 0 || valid * 20 < checked * 19 {
        return None;
    }
    Some(registration)
}

fn pe_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    bytes
        .get(offset..offset + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

/// One `Il2CppType` from the binary's type table: the data
/// word (a type definition index, a pointer to another
/// `Il2CppType`, or a pointer to a generic class / array
/// descriptor, by kind), the attribute flags, the kind, and
/// the by-reference bit.
#[derive(Clone, Copy)]
struct RawType {
    data: u64,
    attrs: u16,
    kind: u8,
    byref: bool,
}

struct Binary<'a> {
    pe: &'a PeImage<'a>,
    registration: &'a Registration,
}

impl Binary<'_> {
    fn u64_at_array(&self, array_va: u64, index: u32) -> Option<u64> {
        self.pe.u64_at_va(array_va + u64::from(index) * 8)
    }

    fn type_at_va(&self, va: u64) -> Result<RawType, String> {
        let offset = self
            .pe
            .va_to_offset(va)
            .ok_or_else(|| format!("type table pointer 0x{va:x} is outside the image"))?;
        let bytes = self.pe.bytes;
        let data =
            pe_u64(bytes, offset).ok_or_else(|| "binary truncated in type table".to_string())?;
        let attrs = u16_at(bytes, offset + 8)
            .ok_or_else(|| "binary truncated in type table".to_string())?;
        let kind = *bytes
            .get(offset + 10)
            .ok_or_else(|| "binary truncated in type table".to_string())?;
        let packed = *bytes
            .get(offset + 11)
            .ok_or_else(|| "binary truncated in type table".to_string())?;
        Ok(RawType {
            data,
            attrs,
            kind,
            byref: packed & 0x40 != 0,
        })
    }

    fn type_at_index(&self, index: i32) -> Result<RawType, String> {
        if index < 0 || index as u32 >= self.registration.types_count {
            return Err(format!(
                "type index {index} is outside the binary's type table of {} entries",
                self.registration.types_count
            ));
        }
        let va = self
            .u64_at_array(self.registration.types_va, index as u32)
            .ok_or_else(|| "binary truncated in type table".to_string())?;
        self.type_at_va(va)
    }

    /// The runtime instance-field offsets of one type
    /// definition: one i32 per field in metadata order
    /// (statics included), relative to the instance start
    /// (object header included).
    fn field_offsets(&self, type_index: usize, count: usize) -> Option<Vec<i32>> {
        let array_va = self.u64_at_array(self.registration.field_offsets_va, type_index as u32)?;
        let base = self.pe.va_to_offset(array_va)?;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            out.push(i32_at(self.pe.bytes, base + i * 4)?);
        }
        Some(out)
    }

    /// The native size of one type definition's value
    /// (its size when embedded in another value), from the
    /// registration's definition-sizes array.
    fn native_size(&self, type_index: usize) -> Option<i32> {
        let sizes_va = self.u64_at_array(self.registration.type_sizes_va, type_index as u32)?;
        self.pe.i32_at_va(sizes_va + 4)
    }
}

// ----------------------------------------------------------------
// Synthesis: metadata + binary -> Vec<AssemblySchema>
// ----------------------------------------------------------------

/// ECMA-335 compressed unsigned integer (the signature
/// blob encoding).
fn write_compressed(out: &mut Vec<u8>, value: u32) {
    if value < 0x80 {
        out.push(value as u8);
    } else if value < 0x4000 {
        out.push(0x80 | (value >> 8) as u8);
        out.push(value as u8);
    } else {
        out.push(0xC0 | (value >> 24) as u8);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    }
}

/// A TypeDefOrRef coded token in a signature blob.
fn write_coded_token(out: &mut Vec<u8>, table: usize, row: usize) {
    let tag = match table {
        TABLE_TYPE_DEF => 0,
        TABLE_TYPE_REF => 1,
        TABLE_TYPE_SPEC => 2,
        _ => unreachable!("coded token table"),
    };
    write_compressed(out, (row as u32) << 2 | tag);
}

struct Synth<'x> {
    metadata: &'x Metadata,
    binary: &'x Binary<'x>,
    /// Type definition index -> owning image index.
    image_of: Vec<usize>,
    /// Image index -> its first type definition index.
    image_type_base: Vec<usize>,
    type_refs: Vec<TypeRefSchema>,
    type_ref_rows: HashMap<(String, String), usize>,
    type_specs: Vec<Vec<u8>>,
    unencodable_fields: usize,
    unencodable_parents: usize,
}

impl<'x> Synth<'x> {
    /// The (table, row) token naming one type definition
    /// from inside the assembly being built: a TypeDef row
    /// when the definition lives in the same image, a
    /// synthesized TypeRef row otherwise.
    fn token_for_typedef(&mut self, image: usize, type_index: usize) -> (usize, usize) {
        if self.image_of.get(type_index) == Some(&image) {
            return (TABLE_TYPE_DEF, type_index - self.image_type_base[image] + 1);
        }
        let type_def = &self.metadata.type_defs[type_index];
        let key = (type_def.namespace.clone(), type_def.name.clone());
        if let Some(&row) = self.type_ref_rows.get(&key) {
            return (TABLE_TYPE_REF, row);
        }
        let owner = self.image_of[type_index];
        self.type_refs.push(TypeRefSchema {
            name: type_def.name.clone(),
            namespace: type_def.namespace.clone(),
            scope_assembly: Some(self.metadata.images[owner].name.clone()),
        });
        let row = self.type_refs.len();
        self.type_ref_rows.insert(key, row);
        (TABLE_TYPE_REF, row)
    }

    fn typedef_of(&self, raw: &RawType) -> Result<usize, String> {
        if raw.data >> 32 != 0 {
            return Err("type data word is not a type definition index".to_string());
        }
        let index = raw.data as usize;
        if index >= self.metadata.type_defs.len() {
            return Err(format!(
                "type definition index {index} is outside the metadata's {} definitions",
                self.metadata.type_defs.len()
            ));
        }
        Ok(index)
    }

    /// Encode one binary type as an ECMA-335 signature
    /// type, allocating TypeRef/TypeSpec rows in the
    /// assembly being built as needed.
    fn encode_type(
        &mut self,
        image: usize,
        raw: &RawType,
        depth: usize,
    ) -> Result<Vec<u8>, String> {
        if depth > TYPE_DEPTH_MAX {
            return Err("type nesting over depth bound".to_string());
        }
        let pe = self.binary.pe;
        let mut out = match raw.kind {
            KIND_VOID => vec![0x01],
            KIND_BOOLEAN => vec![0x02],
            KIND_CHAR => vec![0x03],
            KIND_I1 => vec![0x04],
            KIND_U1 => vec![0x05],
            KIND_I2 => vec![0x06],
            KIND_U2 => vec![0x07],
            KIND_I4 => vec![0x08],
            KIND_U4 => vec![0x09],
            KIND_I8 => vec![0x0A],
            KIND_U8 => vec![0x0B],
            KIND_R4 => vec![0x0C],
            KIND_R8 => vec![0x0D],
            KIND_STRING => vec![0x0E],
            KIND_I => vec![0x18],
            KIND_U => vec![0x19],
            KIND_OBJECT => vec![0x1C],
            KIND_CLASS | KIND_VALUETYPE => {
                let type_index = self.typedef_of(raw)?;
                let (table, row) = self.token_for_typedef(image, type_index);
                let mut out = vec![if raw.kind == KIND_CLASS { 0x12 } else { 0x11 }];
                write_coded_token(&mut out, table, row);
                out
            }
            KIND_SZARRAY => {
                let elem = self.binary.type_at_va(raw.data)?;
                let mut out = vec![0x1D];
                out.extend(self.encode_type(image, &elem, depth + 1)?);
                out
            }
            KIND_ARRAY => {
                let etype_va = pe
                    .u64_at_va(raw.data)
                    .ok_or("binary truncated in array type descriptor")?;
                let rank = *pe
                    .bytes
                    .get(
                        pe.va_to_offset(raw.data)
                            .ok_or("array type descriptor is outside the image")?
                            + 8,
                    )
                    .ok_or("binary truncated in array type descriptor")?;
                let elem = self.binary.type_at_va(etype_va)?;
                let mut out = vec![0x14];
                out.extend(self.encode_type(image, &elem, depth + 1)?);
                write_compressed(&mut out, u32::from(rank));
                write_compressed(&mut out, 0);
                write_compressed(&mut out, 0);
                out
            }
            KIND_GENERICINST => {
                // The generic class descriptor opens with
                // a pointer to the generic definition's own
                // Il2CppType (whose data word is the type
                // definition index and whose kind is the
                // definition's class/value kind), then the
                // generic context's class instantiation.
                let def_va = pe
                    .u64_at_va(raw.data)
                    .ok_or("binary truncated in generic class descriptor")?;
                let def_type = self.binary.type_at_va(def_va)?;
                let type_index = self.typedef_of(&def_type)?;
                let inst_va = pe
                    .u64_at_va(raw.data + 8)
                    .ok_or("binary truncated in generic class descriptor")?;
                let argc = pe
                    .u32_at_va(inst_va)
                    .ok_or("binary truncated in generic instance descriptor")?;
                if argc > 64 {
                    return Err(format!("generic instance arity {argc} over bound"));
                }
                let argv_va = pe
                    .u64_at_va(inst_va + 8)
                    .ok_or("binary truncated in generic instance descriptor")?;
                let (table, row) = self.token_for_typedef(image, type_index);
                let mut out = vec![
                    0x15,
                    match def_type.kind {
                        KIND_VALUETYPE => 0x11,
                        KIND_CLASS => 0x12,
                        other => {
                            return Err(format!(
                                "generic definition's type kind 0x{other:02x} is not a                                  class or value type"
                            ));
                        }
                    },
                ];
                write_coded_token(&mut out, table, row);
                write_compressed(&mut out, argc);
                for i in 0..argc {
                    let arg_va = pe
                        .u64_at_va(argv_va + u64::from(i) * 8)
                        .ok_or("binary truncated in generic instance arguments")?;
                    let arg = self.binary.type_at_va(arg_va)?;
                    out.extend(self.encode_type(image, &arg, depth + 1)?);
                }
                out
            }
            KIND_VAR | KIND_MVAR => {
                let param = self
                    .metadata
                    .generic_params
                    .get(raw.data as usize)
                    .ok_or("generic parameter index is outside the metadata")?;
                let mut out = vec![if raw.kind == KIND_VAR { 0x13 } else { 0x1E }];
                write_compressed(&mut out, u32::from(param.num));
                out
            }
            KIND_PTR => {
                let elem = self.binary.type_at_va(raw.data)?;
                let mut out = vec![0x0F];
                out.extend(self.encode_type(image, &elem, depth + 1)?);
                out
            }
            KIND_BYREF => {
                let elem = self.binary.type_at_va(raw.data)?;
                let mut out = vec![0x10];
                out.extend(self.encode_type(image, &elem, depth + 1)?);
                out
            }
            other => {
                return Err(format!(
                    "il2cpp type kind 0x{other:02x} has no ECMA-335 signature encoding"
                ));
            }
        };
        if raw.byref {
            out.insert(0, 0x10);
        }
        Ok(out)
    }

    /// The `extends` entry for one type definition: a
    /// TypeDef/TypeRef token for an ordinary base, a
    /// synthesized TypeSpec for a generic-instance base.
    fn extends_for(&mut self, image: usize, type_def: &TypeDefRec) -> Option<(usize, usize)> {
        if type_def.parent_type < 0 {
            return None;
        }
        let Ok(raw) = self.binary.type_at_index(type_def.parent_type) else {
            self.unencodable_parents += 1;
            return None;
        };
        if raw.kind == KIND_GENERICINST {
            match self.encode_type(image, &raw, 0) {
                Ok(blob) => {
                    self.type_specs.push(blob);
                    return Some((TABLE_TYPE_SPEC, self.type_specs.len()));
                }
                Err(_) => {
                    self.unencodable_parents += 1;
                    return None;
                }
            }
        }
        match raw.kind {
            KIND_CLASS | KIND_VALUETYPE | KIND_STRING | KIND_OBJECT | KIND_BOOLEAN | KIND_CHAR
            | KIND_I1 | KIND_U1 | KIND_I2 | KIND_U2 | KIND_I4 | KIND_U4 | KIND_I8 | KIND_U8
            | KIND_R4 | KIND_R8 => match self.typedef_of(&raw) {
                Ok(type_index) => Some(self.token_for_typedef(image, type_index)),
                Err(_) => {
                    self.unencodable_parents += 1;
                    None
                }
            },
            _ => {
                self.unencodable_parents += 1;
                None
            }
        }
    }
}

fn synthesize(
    metadata: &Metadata,
    binary: &Binary,
) -> Result<(Vec<AssemblySchema>, Vec<String>), String> {
    // Images must partition the type definition table.
    let mut image_of = vec![usize::MAX; metadata.type_defs.len()];
    let mut image_type_base = vec![0usize; metadata.images.len()];
    for (image_index, image) in metadata.images.iter().enumerate() {
        let start = image.type_start;
        if start < 0 || start as usize + image.type_count as usize > metadata.type_defs.len() {
            return Err(format!(
                "image {} type range ({start} + {}) overruns the type definition table",
                image.name, image.type_count
            ));
        }
        image_type_base[image_index] = start as usize;
        for slot in &mut image_of[start as usize..(start as u32 + image.type_count) as usize] {
            if *slot != usize::MAX {
                return Err("image type ranges overlap".to_string());
            }
            *slot = image_index;
        }
    }
    if image_of.contains(&usize::MAX) {
        return Err("image type ranges do not cover the type definition table".to_string());
    }
    let mut synth = Synth {
        metadata,
        binary,
        image_of,
        image_type_base,
        type_refs: Vec::new(),
        type_ref_rows: HashMap::new(),
        type_specs: Vec::new(),
        unencodable_fields: 0,
        unencodable_parents: 0,
    };
    let mut assemblies = Vec::with_capacity(metadata.images.len());
    for (image_index, image) in metadata.images.iter().enumerate() {
        synth.type_refs = Vec::new();
        synth.type_ref_rows = HashMap::new();
        synth.type_specs = Vec::new();
        let mut schema = AssemblySchema {
            name: image.name.clone(),
            ..AssemblySchema::default()
        };
        // This image's attribute ranges by member token.
        let attr_lo = image.attr_start.max(0) as usize;
        let attr_hi = attr_lo + image.attr_count as usize;
        let mut attr_by_token: HashMap<u32, Vec<String>> = HashMap::new();
        if attr_hi <= metadata.attr_ranges.len() {
            for &(token, start) in &metadata.attr_ranges[attr_lo..attr_hi] {
                if token != 0 {
                    attr_by_token
                        .entry(token)
                        .or_insert_with(|| blob_attribute_names(metadata, start as usize));
                }
            }
        }
        let type_lo = image.type_start as usize;
        let type_hi = type_lo + image.type_count as usize;
        let mut method_local = 1usize;
        for type_index in type_lo..type_hi {
            let type_def = &metadata.type_defs[type_index];
            let field_begin = schema.fields.len() + 1;
            if type_def.field_count > 0 {
                if type_def.field_start < 0 {
                    return Err(format!(
                        "type {} declares fields but has no field range",
                        type_def.name
                    ));
                }
                // The field table groups fields by
                // declaring type but not in type
                // definition order: each definition claims
                // its own declared range, which the image's
                // rows then carry in definition order.
                if type_def.field_start as usize + type_def.field_count as usize
                    > metadata.fields.len()
                {
                    return Err(format!(
                        "field range of type {} overruns the field table",
                        type_def.name
                    ));
                }
                for k in 0..type_def.field_count as usize {
                    let field = &metadata.fields[type_def.field_start as usize + k];
                    let (flags, signature) = match binary.type_at_index(field.type_index) {
                        Ok(raw) => {
                            let signature = match synth.encode_type(image_index, &raw, 0) {
                                Ok(encoded) => {
                                    let mut sig = vec![0x06];
                                    sig.extend(encoded);
                                    sig
                                }
                                Err(_) => {
                                    synth.unencodable_fields += 1;
                                    vec![0x06, 0x00]
                                }
                            };
                            (raw.attrs, signature)
                        }
                        Err(_) => {
                            synth.unencodable_fields += 1;
                            (0, vec![0x06, 0x00])
                        }
                    };
                    schema.fields.push(FieldSchema {
                        flags,
                        name: field.name.clone(),
                        signature,
                    });
                    let local_row = schema.fields.len();
                    if let Some(names) = attr_by_token.get(&field.token)
                        && !names.is_empty()
                    {
                        schema
                            .attributes
                            .insert((TABLE_FIELD, local_row), names.clone());
                    }
                }
            }
            let field_end = schema.fields.len() + 1;
            let method_begin = method_local;
            if type_def.method_count > 0 {
                if type_def.method_start < 0 {
                    return Err(format!(
                        "type {} declares methods but has no method range",
                        type_def.name
                    ));
                }
                if type_def.method_start as usize + type_def.method_count as usize
                    > metadata.methods.len()
                {
                    return Err(format!(
                        "method range of type {} overruns the method table",
                        type_def.name
                    ));
                }
            }
            method_local += type_def.method_count as usize;
            let method_end = method_local;
            let extends = synth.extends_for(image_index, type_def);
            schema.type_defs.push(TypeDefSchema {
                extends,
                field_begin,
                field_end,
                flags: type_def.flags,
                method_begin,
                method_end,
                name: type_def.name.clone(),
                namespace: type_def.namespace.clone(),
            });
            fill_explicit_layout(&mut schema, binary, type_index, type_def, field_begin);
        }
        schema.type_refs = std::mem::take(&mut synth.type_refs);
        schema.type_specs = std::mem::take(&mut synth.type_specs);
        assemblies.push(schema);
    }
    let mut notes = Vec::new();
    if synth.unencodable_fields > 0 {
        notes.push(format!(
            "{} field(s) carry a type with no ECMA-335 signature \
             encoding; their classes refuse by name at layout construction",
            synth.unencodable_fields
        ));
    }
    if synth.unencodable_parents > 0 {
        notes.push(format!(
            "{} type(s) have a base type this source cannot name; \
             their chains end early",
            synth.unencodable_parents
        ));
    }
    Ok((assemblies, notes))
}

/// Populate the explicit-layout tables for one type
/// definition from the binary's native field offsets,
/// when the type is explicit-layout and every instance
/// field's offset is consistent (header-relative, inside
/// the native size). Any inconsistency leaves the type
/// without layout tables, exactly like a Mono assembly
/// that does not declare them.
fn fill_explicit_layout(
    schema: &mut AssemblySchema,
    binary: &Binary,
    type_index: usize,
    type_def: &TypeDefRec,
    field_begin: usize,
) {
    if type_def.flags & TYPE_LAYOUT_MASK != TYPE_EXPLICIT_LAYOUT || type_def.field_count == 0 {
        return;
    }
    let Some(native_size) = binary.native_size(type_index) else {
        return;
    };
    if native_size <= 0 {
        return;
    }
    let Some(offsets) = binary.field_offsets(type_index, type_def.field_count as usize) else {
        return;
    };
    let td_row = schema.type_defs.len(); // the row just pushed is len (1-based)
    let mut staged: Vec<(usize, u32)> = Vec::new();
    for k in 0..type_def.field_count as usize {
        let field = &schema.fields[field_begin - 1 + k];
        if field.flags & (FIELD_STATIC | FIELD_LITERAL | FIELD_NOT_SERIALIZED) != 0 {
            continue;
        }
        let serialized = i64::from(offsets[k]) - INSTANCE_HEADER_SIZE;
        if serialized < 0 || serialized >= i64::from(native_size) {
            return;
        }
        staged.push((field_begin + k, serialized as u32));
    }
    if staged.is_empty() {
        return;
    }
    for (row, offset) in staged {
        schema.field_layouts.insert(row, offset);
    }
    schema.class_layouts.insert(td_row, native_size as u32);
}

// ----------------------------------------------------------------
// Discovery: an IL2CPP title's data directory carries
// il2cpp_data/Metadata/global-metadata.dat (possibly one
// directory level down, when the target is the game root),
// and the native binary sits in the game root beside the
// data directory.
// ----------------------------------------------------------------

fn find_metadata(target: &Path) -> Option<PathBuf> {
    let direct = target.join("il2cpp_data/Metadata/global-metadata.dat");
    if direct.is_file() {
        return Some(direct);
    }
    let mut subs: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(target) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                subs.push(path);
            }
        }
    }
    subs.sort();
    for sub in subs {
        let candidate = sub.join("il2cpp_data/Metadata/global-metadata.dat");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_binary(target: &Path, metadata_path: &Path) -> Option<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    // <root>/<Data>/il2cpp_data/Metadata/global-metadata.dat:
    // the game root is the metadata file's fourth ancestor.
    if let Some(root) = metadata_path.ancestors().nth(4) {
        roots.push(root.to_path_buf());
    }
    roots.push(target.to_path_buf());
    if let Some(parent) = target.parent() {
        roots.push(parent.to_path_buf());
    }
    for root in roots {
        for name in ["GameAssembly.dll", "libil2cpp.so"] {
            let candidate = root.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Load one IL2CPP title's layout schemas, in the shape
/// `load_managed_schemas` returns for the Mono path: the
/// synthesized assemblies plus named notes. A directory
/// with no IL2CPP metadata yields no schemas and no notes
/// (it is simply not an IL2CPP title); a title whose
/// metadata is present but unreadable yields a note naming
/// why, and no schemas — the expand rung then refuses its
/// classes exactly as it does today, with the reason on
/// the record.
pub fn load_il2cpp_schemas(target: &Path) -> (Vec<AssemblySchema>, Vec<String>) {
    let Some(metadata_path) = find_metadata(target) else {
        return (Vec::new(), Vec::new());
    };
    let fail = |error: String| (Vec::new(), vec![format!("il2cpp layout source: {error}")]);
    let Some(binary_path) = find_binary(target, &metadata_path) else {
        return fail(format!(
            "global-metadata.dat found at {} but no GameAssembly binary beside it",
            metadata_path.display()
        ));
    };
    let metadata_bytes = match std::fs::read(&metadata_path) {
        Ok(bytes) => bytes,
        Err(error) => return fail(format!("cannot read {}: {error}", metadata_path.display())),
    };
    let binary_bytes = match std::fs::read(&binary_path) {
        Ok(bytes) => bytes,
        Err(error) => return fail(format!("cannot read {}: {error}", binary_path.display())),
    };
    let metadata = match parse_metadata(&metadata_bytes) {
        Ok(metadata) => metadata,
        Err(error) => return fail(error),
    };
    let pe = match PeImage::parse(&binary_bytes) {
        Ok(pe) => pe,
        Err(error) => return fail(error),
    };
    let registration = match find_registration(&pe, &metadata) {
        Ok(registration) => registration,
        Err(error) => return fail(error),
    };
    let binary = Binary {
        pe: &pe,
        registration: &registration,
    };
    match synthesize(&metadata, &binary) {
        Ok((assemblies, mut notes)) => {
            for note in &mut notes {
                *note = format!("il2cpp layout source: {note}");
            }
            (assemblies, notes)
        }
        Err(error) => fail(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unity_compressed_uint_vectors() {
        assert_eq!(read_unity_compressed_uint(&[0x02], 0), Some((2, 1)));
        assert_eq!(read_unity_compressed_uint(&[0x7F], 0), Some((127, 1)));
        assert_eq!(read_unity_compressed_uint(&[0x80, 0x05], 0), Some((5, 2)));
        assert_eq!(
            read_unity_compressed_uint(&[0x81, 0x2C], 0),
            Some(((1 << 8) | 0x2C, 2))
        );
        assert_eq!(
            read_unity_compressed_uint(&[0xC0, 0x01, 0x02, 0x03], 0),
            Some((0x0001_0203, 4))
        );
        assert_eq!(
            read_unity_compressed_uint(&[0xF0, 0x78, 0x56, 0x34, 0x12], 0),
            Some((0x1234_5678, 5))
        );
        assert_eq!(read_unity_compressed_uint(&[0xFF], 0), Some((u32::MAX, 1)));
        assert_eq!(
            read_unity_compressed_uint(&[0xFE], 0),
            Some((u32::MAX - 1, 1))
        );
        assert_eq!(read_unity_compressed_uint(&[], 0), None);
        assert_eq!(read_unity_compressed_uint(&[0x80], 0), None);
    }

    #[test]
    fn ecma_compressed_encodings_are_byte_exact() {
        let cases: [(u32, &[u8]); 7] = [
            (0, &[0x00]),
            (1, &[0x01]),
            (0x7F, &[0x7F]),
            (0x80, &[0x80, 0x80]),
            (0x3FFF, &[0xBF, 0xFF]),
            (0x4000, &[0xC0, 0x00, 0x40, 0x00]),
            (0x1FFF_FFFF, &[0xDF, 0xFF, 0xFF, 0xFF]),
        ];
        for (value, expected) in cases {
            let mut out = Vec::new();
            write_compressed(&mut out, value);
            assert_eq!(out, expected, "encoding of {value:#x}");
        }
        // A coded TypeDefOrRef token: row 5, TypeDef tag 0.
        let mut out = Vec::new();
        write_coded_token(&mut out, TABLE_TYPE_DEF, 5);
        assert_eq!(out, vec![0x14]);
        // The schema parser reads back what the synthesizer
        // writes: a field of System.Int32, and a string array.
        let sig = fathom_managed::schema::parse_field_signature(&[0x06, 0x08], 0).unwrap();
        assert!(matches!(
            sig.kind,
            fathom_managed::schema::SigKind::Prim("i4")
        ));
        let sig = fathom_managed::schema::parse_field_signature(&[0x06, 0x1D, 0x0E], 0).unwrap();
        assert!(matches!(
            sig.kind,
            fathom_managed::schema::SigKind::SzArray(_)
        ));
    }

    #[test]
    fn metadata_version_bounds_are_named() {
        // A header with the right magic but an unsupported
        // version refuses by name, not by misparsing.
        let mut bytes = vec![0u8; 512];
        bytes[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
        bytes[4..8].copy_from_slice(&30u32.to_le_bytes());
        let error = match parse_metadata(&bytes) {
            Ok(_) => panic!("version 30 must refuse"),
            Err(error) => error,
        };
        assert!(error.contains("version 30"), "{error}");
        // Version 31 is inside the bounds: an all-zero
        // section table parses as an empty metadata file
        // rather than tripping the version refusal.
        bytes[4..8].copy_from_slice(&31u32.to_le_bytes());
        let metadata = parse_metadata(&bytes).expect("version 31 parses");
        assert!(metadata.type_defs.is_empty());
        // Version 39 is inside the bounds the same way,
        // and version 38 still refuses by name.
        bytes[4..8].copy_from_slice(&39u32.to_le_bytes());
        let metadata = parse_metadata(&bytes).expect("version 39 parses");
        assert!(metadata.type_defs.is_empty());
        bytes[4..8].copy_from_slice(&38u32.to_le_bytes());
        let error = match parse_metadata(&bytes) {
            Ok(_) => panic!("version 38 must refuse"),
            Err(error) => error,
        };
        assert!(error.contains("version 38"), "{error}");
        bytes[0] = 0;
        let error = match parse_metadata(&bytes) {
            Ok(_) => panic!("bad magic must refuse"),
            Err(error) => error,
        };
        assert!(error.contains("magic"), "{error}");
    }

    #[test]
    fn validation_v31_method_records_use_the_36_byte_stride() {
        // A minimal version-31 metadata file: one attribute
        // type with two .ctor methods (36-byte records), one
        // field-carrying type, one image. The attribute blob
        // names the SECOND constructor; reading it back
        // through the method table proves the stride — at
        // the version-29 stride the second record's
        // declaring type would be read out of the first
        // record's tail and the name would not resolve.
        let mut heap: Vec<u8> = vec![0];
        let add_str = |heap: &mut Vec<u8>, value: &str| -> u32 {
            let index = heap.len() as u32;
            heap.extend_from_slice(value.as_bytes());
            heap.push(0);
            index
        };
        let n_attr = add_str(&mut heap, "MarkerAttribute");
        let n_ns = add_str(&mut heap, "UnityEngine");
        let n_holder = add_str(&mut heap, "Holder");
        let n_empty = add_str(&mut heap, "");
        let n_field = add_str(&mut heap, "Field");
        let n_image = add_str(&mut heap, "Game.dll");
        let mut methods = Vec::new();
        for _ in 0..2 {
            let mut row = vec![0u8; METHOD_DEF_SIZE_V31];
            row[4..8].copy_from_slice(&0_i32.to_le_bytes());
            methods.extend_from_slice(&row);
        }
        let mut type_defs = Vec::new();
        for (name, ns, field_start, field_count) in [
            (n_attr, n_ns, -1_i32, 0_u16),
            (n_holder, n_empty, 0, 1),
        ] {
            let mut row = vec![0u8; TYPE_DEF_SIZE];
            row[0..4].copy_from_slice(&name.to_le_bytes());
            row[4..8].copy_from_slice(&ns.to_le_bytes());
            row[32..36].copy_from_slice(&field_start.to_le_bytes());
            row[68..70].copy_from_slice(&field_count.to_le_bytes());
            type_defs.extend_from_slice(&row);
        }
        let mut fields = Vec::new();
        {
            let mut row = vec![0u8; FIELD_DEF_SIZE];
            row[0..4].copy_from_slice(&n_field.to_le_bytes());
            fields.extend_from_slice(&row);
        }
        let mut images = Vec::new();
        {
            let mut row = vec![0u8; IMAGE_DEF_SIZE];
            row[0..4].copy_from_slice(&n_image.to_le_bytes());
            row[12..16].copy_from_slice(&2_u32.to_le_bytes());
            images.extend_from_slice(&row);
        }
        // Blob: count 1, constructor method index 1.
        let attr_data: Vec<u8> = vec![1, 1, 0, 0, 0];
        let mut bytes = vec![0u8; 8 + 31 * 8];
        let place = |pair: usize, data: &[u8], bytes: &mut Vec<u8>| {
            let at = 8 + pair * 8;
            let offset = bytes.len() as u32;
            bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&(data.len() as u32).to_le_bytes());
            bytes.extend_from_slice(data);
        };
        place(2, &heap, &mut bytes);
        place(5, &methods, &mut bytes);
        place(11, &fields, &mut bytes);
        place(19, &type_defs, &mut bytes);
        place(20, &images, &mut bytes);
        place(24, &attr_data, &mut bytes);
        bytes[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
        bytes[4..8].copy_from_slice(&31u32.to_le_bytes());
        let metadata = parse_metadata(&bytes).expect("v31 fixture parses");
        assert_eq!(metadata.methods.len(), 2);
        assert_eq!(metadata.methods[1].declaring_type, 0);
        assert_eq!(
            blob_attribute_names(&metadata, 0),
            vec!["UnityEngine.MarkerAttribute".to_string()]
        );
    }

    #[test]
    fn validation_v39_records_use_the_packed_layout() {
        // A minimal version-39 metadata file: (offset,
        // size, count) header triples and packed records.
        // One attribute type with two .ctor methods
        // (30-byte records, 16-bit declaring types), one
        // field-carrying type, the System.Enum definition,
        // one enum whose parent slot carries its underlying
        // type's by-value index, that underlying type, and
        // one image. The attribute blob names the SECOND
        // constructor; reading it back through the method
        // table proves the method stride and the declaring
        // offset, and the enum's parent must come back
        // normalized to System.Enum's by-value index.
        let mut heap: Vec<u8> = vec![0];
        let add_str = |heap: &mut Vec<u8>, value: &str| -> u32 {
            let index = heap.len() as u32;
            heap.extend_from_slice(value.as_bytes());
            heap.push(0);
            index
        };
        let n_attr = add_str(&mut heap, "MarkerAttribute");
        let n_unity = add_str(&mut heap, "UnityEngine");
        let n_holder = add_str(&mut heap, "Holder");
        let n_empty = add_str(&mut heap, "");
        let n_field = add_str(&mut heap, "Field");
        let n_image = add_str(&mut heap, "Game.dll");
        let n_enum = add_str(&mut heap, "Enum");
        let n_system = add_str(&mut heap, "System");
        let n_my_enum = add_str(&mut heap, "MyEnum");
        let n_int32 = add_str(&mut heap, "Int32");
        // Method records: 30 bytes, the declaring type a
        // 16-bit index at +4; both constructors belong to
        // type 0.
        let mut methods = Vec::new();
        for _ in 0..2 {
            let mut row = vec![0u8; METHOD_DEF_SIZE_V39];
            row[4..6].copy_from_slice(&0_u16.to_le_bytes());
            methods.extend_from_slice(&row);
        }
        // Type definitions: 76-byte packed records —
        // (name, namespace, by-value, parent, field start,
        // field count, method start, method count,
        // bitfield). MyEnum's parent slot carries Int32's
        // by-value index (15), the underlying-type shape;
        // its bitfield carries the is-enum bit.
        let mut type_defs = Vec::new();
        for (name, ns, byval, parent, fstart, fcount, mstart, mcount, bitfield) in [
            (n_attr, n_unity, 10_i32, -1_i32, -1_i32, 0_u16, 0_i32, 2_u16, 0_u32),
            (n_holder, n_empty, 11, -1, 0, 1, 2, 0, 0),
            (n_enum, n_system, 12, 13, -1, 0, 2, 0, 0),
            (n_my_enum, n_empty, 14, 15, -1, 0, 2, 0, 0x2),
            (n_int32, n_system, 15, -1, -1, 0, 2, 0, 0),
        ] {
            let mut row = vec![0u8; TYPE_DEF_SIZE_V39];
            row[0..4].copy_from_slice(&name.to_le_bytes());
            row[4..8].copy_from_slice(&ns.to_le_bytes());
            row[8..10].copy_from_slice(&(byval as u16).to_le_bytes());
            row[12..14].copy_from_slice(&(parent as i16).to_le_bytes());
            row[20..24].copy_from_slice(&fstart.to_le_bytes());
            row[24..28].copy_from_slice(&mstart.to_le_bytes());
            row[52..54].copy_from_slice(&mcount.to_le_bytes());
            row[56..58].copy_from_slice(&fcount.to_le_bytes());
            row[68..72].copy_from_slice(&bitfield.to_le_bytes());
            type_defs.extend_from_slice(&row);
        }
        // One field: a 10-byte record, a 16-bit type index
        // at +4 and the token at +6.
        let mut fields = Vec::new();
        {
            let mut row = vec![0u8; FIELD_DEF_SIZE_V39];
            row[0..4].copy_from_slice(&n_field.to_le_bytes());
            row[4..6].copy_from_slice(&11_u16.to_le_bytes());
            row[6..10].copy_from_slice(&0x0400_0001_u32.to_le_bytes());
            fields.extend_from_slice(&row);
        }
        // One image: a 36-byte record, a 16-bit type range
        // at +8/+10 and the attribute range at +28/+32.
        let mut images = Vec::new();
        {
            let mut row = vec![0u8; IMAGE_DEF_SIZE_V39];
            row[0..4].copy_from_slice(&n_image.to_le_bytes());
            row[8..10].copy_from_slice(&0_u16.to_le_bytes());
            row[10..12].copy_from_slice(&5_u16.to_le_bytes());
            row[28..32].copy_from_slice(&0_i32.to_le_bytes());
            row[32..36].copy_from_slice(&1_u32.to_le_bytes());
            images.extend_from_slice(&row);
        }
        // One attribute range: the field's token, its blob
        // at offset 0 (count 1, constructor index 1).
        let mut attr_ranges = Vec::new();
        attr_ranges.extend_from_slice(&0x0400_0001_u32.to_le_bytes());
        attr_ranges.extend_from_slice(&0_u32.to_le_bytes());
        let attr_data: Vec<u8> = vec![1, 1, 0, 0, 0];
        let mut bytes = vec![0u8; 8 + 31 * 12];
        let place = |pair: usize, data: &[u8], count: u32, bytes: &mut Vec<u8>| {
            let at = 8 + pair * 12;
            let offset = bytes.len() as u32;
            bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&(data.len() as u32).to_le_bytes());
            bytes[at + 8..at + 12].copy_from_slice(&count.to_le_bytes());
            bytes.extend_from_slice(data);
        };
        place(2, &heap, 0, &mut bytes);
        place(5, &methods, 2, &mut bytes);
        place(11, &fields, 1, &mut bytes);
        place(19, &type_defs, 5, &mut bytes);
        place(20, &images, 1, &mut bytes);
        place(24, &attr_data, 0, &mut bytes);
        place(25, &attr_ranges, 1, &mut bytes);
        bytes[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
        bytes[4..8].copy_from_slice(&39u32.to_le_bytes());
        let metadata = parse_metadata(&bytes).expect("v39 fixture parses");
        assert_eq!(metadata.methods.len(), 2);
        assert_eq!(metadata.methods[1].declaring_type, 0);
        assert_eq!(metadata.fields.len(), 1);
        assert_eq!(metadata.fields[0].type_index, 11);
        assert_eq!(metadata.fields[0].token, 0x0400_0001);
        assert_eq!(metadata.images.len(), 1);
        assert_eq!(metadata.images[0].type_count, 5);
        assert_eq!(metadata.attr_ranges.len(), 1);
        // The enum's stored parent (15, its underlying
        // type's by-value index) is normalized to
        // System.Enum's by-value index (12); the other
        // records' parents are untouched.
        assert_eq!(metadata.type_defs[3].parent_type, 12);
        assert_eq!(metadata.type_defs[1].parent_type, -1);
        assert_eq!(metadata.type_defs[0].byval_type, 10);
        assert_eq!(
            blob_attribute_names(&metadata, 0),
            vec!["UnityEngine.MarkerAttribute".to_string()]
        );
    }

    #[test]
    fn blob_head_yields_ctor_declaring_types() {
        // Two attributes: ctor method indices 0 and 1,
        // declared by two different attribute types.
        let metadata = Metadata {
            type_defs: vec![
                TypeDefRec {
                    name: "SerializeField".to_string(),
                    namespace: "UnityEngine".to_string(),
                    byval_type: 0,
                    parent_type: -1,
                    flags: 0,
                    field_start: -1,
                    field_count: 0,
                    method_start: -1,
                    method_count: 0,
                },
                TypeDefRec {
                    name: "NonSerializedAttribute".to_string(),
                    namespace: "System".to_string(),
                    byval_type: 0,
                    parent_type: -1,
                    flags: 0,
                    field_start: -1,
                    field_count: 0,
                    method_start: -1,
                    method_count: 0,
                },
            ],
            fields: Vec::new(),
            methods: vec![
                MethodRec { declaring_type: 0 },
                MethodRec { declaring_type: 1 },
            ],
            generic_params: Vec::new(),
            images: Vec::new(),
            attr_data: vec![0x02, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            attr_ranges: Vec::new(),
        };
        assert_eq!(
            blob_attribute_names(&metadata, 0),
            vec![
                "UnityEngine.SerializeField".to_string(),
                "System.NonSerializedAttribute".to_string(),
            ]
        );
        // A corrupt head (absurd count) yields nothing.
        let mut metadata = metadata;
        metadata.attr_data = vec![0x40];
        assert!(blob_attribute_names(&metadata, 0).is_empty());
    }
}
