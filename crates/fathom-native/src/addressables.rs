//! Unity Addressables catalog census (`census_addressables`).
//!
//! Reads a Unity Addressables content catalog — the address
//! map that ties every addressable key to the resource
//! locations (and, for bundles, the bundle file) behind it —
//! and reports the full map: keys, locations with primary
//! key, internal id, provider, resource type, dependencies,
//! and bundle request options where the catalog carries
//! them. The catalog file is the only artefact read; no
//! bundle is opened.
//!
//! Two serializations are supported, detected by content:
//!
//! - **Binary (`catalog.bin`)**: the `BinaryStorageBuffer`
//!   flat-buffer format written by Addressables 2.x
//!   (`ContentCatalogData` header version 2). The layout was
//!   recovered from the artefact's own shipped assemblies
//!   (game #22's Addressables 2.9.1 `BinaryStorageBuffer`,
//!   `ContentCatalogData`, and `ResourceLocation` sources,
//!   decompiled from the game's Managed DLLs) and verified
//!   against the game's catalog and a second title's. Every
//!   id in the buffer is a byte offset; value arrays carry a
//!   uint32 byte-length prefix four bytes before the id;
//!   strings carry flag bits in the id (bit 31 = UTF-16LE,
//!   bit 30 = a separator-joined dynamic string whose chain
//!   assembles in reverse order). The header magic is the
//!   .NET string hash of "ContentCatalogData", recomputed
//!   here and checked, not trusted. Other header versions
//!   are refused by name: the recovered layout is version 2.
//! - **JSON (`catalog.json`)**: the Addressables 1.x
//!   serialization — a JSON shell (`m_LocatorId`,
//!   `m_InternalIds`, `m_ProviderIds`, `m_resourceTypes`,
//!   provider data) plus four base64 buffers. Their layouts
//!   were reversed from game #1's artefact and verified by
//!   exact buffer consumption and cross-checks (bucket key
//!   offsets land on key records; every entry appears in
//!   its primary key's bucket): keys are a count followed by
//!   type-tagged records in the `SerializationUtilities`
//!   ObjectType layout recovered from a shipped title's own
//!   `Unity.Addressables.dll` (game #250): tag 0 = ASCII
//!   string and tag 1 = Unicode string (both int32 byte
//!   length + bytes, ASCII / UTF-16LE), tag 2 = uint16,
//!   tag 3 = uint32, tag 4 = int32 (fixed-width little-endian,
//!   no length), tag 5 = Hash128 (one length byte + ASCII
//!   hex), tag 6 = Type (one length byte + the type's GUID:
//!   16 raw bytes in .NET Guid byte order, or its ASCII
//!   string form), tag 7 = a JSON-serialised object (one
//!   length byte + ASCII assembly name, one length byte +
//!   ASCII class name, int32 payload byte length, UTF-16LE
//!   JSON payload); tags above 7 are refused by name, buckets
//!   are (key-data offset, count, entry indices) records,
//!   entries are fixed 28-byte records of seven int32
//!   indices, and extra-data objects are a prefix byte, two
//!   7-bit-length-prefixed type strings, an int32 payload
//!   byte length, and the payload (AssetBundleRequestOptions
//!   payloads are UTF-16LE JSON). Non-empty
//!   `m_InternalIdPrefixes` are refused by name — the one
//!   specimen in the seats carries none, so the prefix
//!   encoding is outside the recovered evidence.
//!
//! Version-specific behaviour is named where it occurs:
//! the binary reader implements header version 2 only; the
//! JSON reader implements the 1.x buffer set only. A
//! catalog that matches neither is refused with both
//! failures named. Malformed buffers (bad magic, out-of-
//! range offsets, broken string chains, mismatched bucket
//! offsets) are integrity refusals, never partial maps.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine;
use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

/// Catalog files are a few megabytes in every specimen the
/// seats hold; the bound exists so a misdirected target (a
/// bundle, a whole game tree file) is refused, not read.
const CATALOG_BYTES_MAX: u64 = 536_870_912;

const NULL_ID: u32 = u32::MAX;
const UNICODE_FLAG: u32 = 0x8000_0000;
const DYNAMIC_FLAG: u32 = 0x4000_0000;
const ID_MASK: u32 = 0x3FFF_FFFF;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

/// The .NET Framework string hash (the algorithm Unity's
/// Mono also uses for `string.GetHashCode`): the catalog
/// header's magic is this hash of "ContentCatalogData",
/// recomputed so the check is a derivation, not a constant
/// copied from one specimen.
fn dotnet_string_hash(text: &str) -> i32 {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut hash1: i32 = 5381;
    let mut hash2: i32 = 5381;
    let mut i = 0;
    while i < units.len() {
        hash1 = (hash1 << 5).wrapping_add(hash1) ^ i32::from(units[i]);
        if i + 1 >= units.len() {
            break;
        }
        hash2 = (hash2 << 5).wrapping_add(hash2) ^ i32::from(units[i + 1]);
        i += 2;
    }
    hash1.wrapping_add(hash2.wrapping_mul(1_566_083_941))
}

/// Bounds-checked reader over a BinaryStorageBuffer.
struct BinReader<'a> {
    buf: &'a [u8],
}

impl<'a> BinReader<'a> {
    fn bytes_at(&self, offset: usize, len: usize) -> Result<&'a [u8]> {
        self.buf.get(offset..offset.saturating_add(len)).ok_or_else(|| {
            mismatch(format!(
                "binary catalog read of {len} bytes at offset {offset} exceeds the {}-byte buffer",
                self.buf.len()
            ))
        })
    }

    fn u32_at(&self, offset: usize) -> Result<u32> {
        let b = self.bytes_at(offset, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i32_at(&self, offset: usize) -> Result<i32> {
        Ok(self.u32_at(offset)? as i32)
    }

    fn i64_at(&self, offset: usize) -> Result<i64> {
        let b = self.bytes_at(offset, 8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// A value array: uint32 byte length at `id - 4`, then
    /// that many bytes of uint32 elements at `id`.
    fn value_array_u32(&self, id: u32, what: &str) -> Result<Vec<u32>> {
        if id < 4 {
            return Err(mismatch(format!(
                "{what}: value array id {id} has no room for its length prefix"
            )));
        }
        let byte_len = self.u32_at((id - 4) as usize)? as usize;
        if !byte_len.is_multiple_of(4) {
            return Err(mismatch(format!(
                "{what}: value array byte length {byte_len} is not a multiple of 4"
            )));
        }
        let data = self.bytes_at(id as usize, byte_len)?;
        let mut out = Vec::with_capacity(byte_len / 4);
        for chunk in data.as_chunks::<4>().0 {
            out.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        Ok(out)
    }

    /// A plain (non-dynamic) string body at a masked offset:
    /// uint32 byte length at `offset - 4`, then the bytes.
    fn string_body(&self, offset: u32, unicode: bool) -> Result<String> {
        if offset < 4 {
            return Err(mismatch(format!(
                "string at offset {offset} has no room for its length prefix"
            )));
        }
        let byte_len = self.u32_at((offset - 4) as usize)? as usize;
        let data = self.bytes_at(offset as usize, byte_len)?;
        if unicode {
            if !byte_len.is_multiple_of(2) {
                return Err(mismatch(format!(
                    "UTF-16 string at offset {offset} has odd byte length {byte_len}"
                )));
            }
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Ok(String::from_utf16_lossy(&units))
        } else {
            // The writer stores 7-bit ASCII here (non-ASCII
            // characters are substituted before storage), so
            // a lossy UTF-8 decode is exact on stored data.
            Ok(String::from_utf8_lossy(data).into_owned())
        }
    }

    /// `ReadAutoEncodedString`: flag bit 31 selects UTF-16LE.
    fn string_auto(&self, id: u32) -> Result<Option<String>> {
        if id == NULL_ID {
            return Ok(None);
        }
        let unicode = id & UNICODE_FLAG != 0;
        Ok(Some(self.string_body(id & ID_MASK, unicode)?))
    }

    /// `ReadString` with a separator: dynamic strings (flag
    /// bit 30) are chains of segments assembled in reverse
    /// chain order, joined by the separator.
    fn string_sep(&self, id: u32, separator: char) -> Result<Option<String>> {
        if id == NULL_ID {
            return Ok(None);
        }
        if separator == '\0' {
            return self.string_auto(id);
        }
        if id & DYNAMIC_FLAG == 0 {
            return self.string_auto(id);
        }
        let mut segments: Vec<String> = Vec::new();
        let max_nodes = self.buf.len() / 8 + 1;
        let mut current = id;
        while current != NULL_ID {
            if segments.len() > max_nodes {
                return Err(mismatch(
                    "dynamic string chain exceeds the buffer bound (cycle or corruption)"
                        .to_string(),
                ));
            }
            let node = (current & ID_MASK) as usize;
            let segment_id = self.u32_at(node)?;
            let next_id = self.u32_at(node + 4)?;
            let segment = self.string_auto(segment_id)?.ok_or_else(|| {
                mismatch("dynamic string segment id is null inside a chain".to_string())
            })?;
            segments.push(segment);
            current = next_id;
        }
        segments.reverse();
        Ok(Some(segments.join(&separator.to_string())))
    }

    /// A `TypeSerializer.Data` struct at `id` (assembly and
    /// class string ids, both read with '.' as separator).
    fn type_at(&self, id: u32) -> Result<Value> {
        let assembly_id = self.u32_at(id as usize)?;
        let class_id = self.u32_at(id as usize + 4)?;
        let class = self.string_sep(class_id, '.')?.unwrap_or_default();
        let assembly = self.string_sep(assembly_id, '.')?.unwrap_or_default();
        Ok(json!({"assembly": assembly, "class": class}))
    }

    /// An object written with its type data: an
    /// `ObjectTypeData` pair at `id`, then the payload read
    /// per the named type. Types outside the recovered set
    /// are reported as uninterpreted with their payload
    /// offset named — never silently dropped.
    fn object_at(&self, id: u32) -> Result<Option<Value>> {
        if id == NULL_ID {
            return Ok(None);
        }
        let type_id = self.u32_at(id as usize)?;
        let object_id = self.u32_at(id as usize + 4)?;
        let ty = self.type_at(type_id)?;
        let class = ty["class"].as_str().unwrap_or("").to_string();
        let data = match class.as_str() {
            "System.String" => {
                let string_id = self.u32_at(object_id as usize)?;
                let separator = {
                    let b = self.bytes_at(object_id as usize + 4, 2)?;
                    u16::from_le_bytes([b[0], b[1]])
                };
                let sep_char = char::from_u32(u32::from(separator)).unwrap_or('\0');
                json!(self.string_sep(string_id, sep_char)?.unwrap_or_default())
            }
            "System.Int32" => json!(self.i32_at(object_id as usize)?),
            "System.Int64" => json!(self.i64_at(object_id as usize)?),
            "System.Boolean" => json!(self.bytes_at(object_id as usize, 1)?[0] != 0),
            "UnityEngine.Hash128" => {
                json!(hex_bytes(self.bytes_at(object_id as usize, 16)?))
            }
            "System.Type" => self.type_at(object_id)?,
            "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleRequestOptions" => {
                self.bundle_options_at(object_id)?
            }
            _ => json!({
                "payload_offset": object_id,
                "uninterpreted": true,
            }),
        };
        Ok(Some(json!({"data": data, "type": ty})))
    }

    /// `AssetBundleRequestOptions.SerializedData` at `id`:
    /// hash id, bundle-name id, crc, bundle size, and the
    /// common-options struct id.
    fn bundle_options_at(&self, id: u32) -> Result<Value> {
        let at = id as usize;
        let hash_id = self.u32_at(at)?;
        let name_id = self.u32_at(at + 4)?;
        let crc = self.u32_at(at + 8)?;
        let bundle_size = self.u32_at(at + 12)?;
        let common_id = self.u32_at(at + 16)? as usize;
        let hash = hex_bytes(self.bytes_at(hash_id as usize, 16)?);
        let bundle_name = self.string_sep(name_id, '_')?.unwrap_or_default();
        let timeout = {
            let b = self.bytes_at(common_id, 2)?;
            i16::from_le_bytes([b[0], b[1]])
        };
        let redirect_limit = self.bytes_at(common_id + 2, 1)?[0];
        let retry_count = self.bytes_at(common_id + 3, 1)?[0];
        let flags = self.i32_at(common_id + 4)?;
        Ok(json!({
            "asset_load_mode_bit": flags & 1,
            "bundle_name": bundle_name,
            "bundle_size": bundle_size,
            "chunked_transfer": flags & 2 != 0,
            "clear_other_cached_versions_when_loaded": flags & 16 != 0,
            "crc": crc,
            "flags": flags,
            "hash": hash,
            "redirect_limit": redirect_limit,
            "retry_count": retry_count,
            "timeout": timeout,
            "use_crc_for_cached_bundle": flags & 4 != 0,
            "use_unity_web_request_for_local_bundles": flags & 8 != 0,
        }))
    }

    /// An `ObjectInitializationData.Data` struct at `offset`
    /// (providers are stored as the bare struct, without an
    /// object-type wrapper).
    fn provider_at(&self, offset: u32) -> Result<Value> {
        let at = offset as usize;
        let id = self.u32_at(at)?;
        let type_id = self.u32_at(at + 4)?;
        let data_id = self.u32_at(at + 8)?;
        Ok(json!({
            "data": self.string_auto(data_id)?,
            "id": self.string_auto(id)?.unwrap_or_default(),
            "type": self.type_at(type_id)?,
        }))
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// One decoded resource location (binary form, before
/// dependency ids are remapped to location indices).
struct RawLocation {
    primary_key: String,
    internal_id: String,
    provider: String,
    resource_type: Value,
    dependency_ids: Vec<u32>,
    dependency_hash: i32,
    extra: Value,
}

/// Parse a binary (BinaryStorageBuffer v2) catalog into
/// the census document.
fn parse_binary_catalog(buf: &[u8]) -> Result<Value> {
    let reader = BinReader { buf };
    if buf.len() < 32 {
        return Err(mismatch(format!(
            "binary catalog is {} bytes; the ContentCatalogData header alone is 32",
            buf.len()
        )));
    }
    let magic = reader.i32_at(0)?;
    let expected_magic = dotnet_string_hash("ContentCatalogData");
    if magic != expected_magic {
        return Err(mismatch(format!(
            "binary catalog magic {magic:#x} is not the .NET string hash of \"ContentCatalogData\" ({expected_magic:#x})"
        )));
    }
    let version = reader.i32_at(4)?;
    if version != 2 {
        return Err(mismatch(format!(
            "binary catalog header version is {version}; the recovered BinaryStorageBuffer layout is version 2"
        )));
    }
    let keys_offset = reader.u32_at(8)?;
    let id_offset = reader.u32_at(12)?;
    let instance_provider = reader.u32_at(16)?;
    let scene_provider = reader.u32_at(20)?;
    let init_objects = reader.u32_at(24)?;
    let build_hash_offset = reader.u32_at(28)?;

    let locator_id = reader
        .string_auto(id_offset)?
        .ok_or_else(|| mismatch("binary catalog locator id string is null".to_string()))?;
    let build_result_hash = reader.string_auto(build_hash_offset)?;

    let mut resource_providers: Vec<Value> = Vec::new();
    for oid_offset in reader.value_array_u32(init_objects, "resource provider array")? {
        resource_providers.push(reader.provider_at(oid_offset)?);
    }
    let providers = json!({
        "instance": reader.provider_at(instance_provider)?,
        "resource": resource_providers,
        "scene": reader.provider_at(scene_provider)?,
    });

    // Keys: a value array of KeyData pairs (key object id,
    // location-set value-array id).
    if keys_offset < 4 {
        return Err(mismatch(
            "binary catalog keys offset has no room for its length prefix".to_string(),
        ));
    }
    let keys_byte_len = reader.u32_at((keys_offset - 4) as usize)? as usize;
    if !keys_byte_len.is_multiple_of(8) {
        return Err(mismatch(format!(
            "binary catalog key data is {keys_byte_len} bytes, not a whole number of 8-byte KeyData records"
        )));
    }
    let key_count = keys_byte_len / 8;
    let mut key_rows: Vec<(Value, Value, Vec<u32>)> = Vec::with_capacity(key_count);
    let mut worklist: Vec<u32> = Vec::new();
    for i in 0..key_count {
        let at = keys_offset as usize + 8 * i;
        let key_object = reader.u32_at(at)?;
        let location_set = reader.u32_at(at + 4)?;
        let key = reader
            .object_at(key_object)?
            .ok_or_else(|| mismatch(format!("binary catalog key {i} has a null key object")))?;
        let location_ids = reader.value_array_u32(location_set, "key location set")?;
        worklist.extend(location_ids.iter().copied());
        key_rows.push((key["type"].clone(), key["data"].clone(), location_ids));
    }

    // Locations: decode the closure over key references
    // and dependency references.
    let mut locations: BTreeMap<u32, RawLocation> = BTreeMap::new();
    while let Some(id) = worklist.pop() {
        if locations.contains_key(&id) {
            continue;
        }
        let at = id as usize;
        let primary_key_offset = reader.u32_at(at)?;
        let internal_id_offset = reader.u32_at(at + 4)?;
        let provider_offset = reader.u32_at(at + 8)?;
        let dependency_set = reader.u32_at(at + 12)?;
        let dependency_hash = reader.i32_at(at + 16)?;
        let extra_offset = reader.u32_at(at + 20)?;
        let type_id = reader.u32_at(at + 24)?;
        let dependency_ids = if dependency_set == NULL_ID {
            Vec::new()
        } else {
            reader.value_array_u32(dependency_set, "location dependency set")?
        };
        let extra = match reader.object_at(extra_offset)? {
            Some(object) => object,
            None => Value::Null,
        };
        let location = RawLocation {
            primary_key: reader
                .string_sep(primary_key_offset, '/')?
                .unwrap_or_default(),
            internal_id: reader
                .string_sep(internal_id_offset, '/')?
                .unwrap_or_default(),
            provider: reader.string_sep(provider_offset, '.')?.unwrap_or_default(),
            resource_type: reader.type_at(type_id)?,
            dependency_ids: dependency_ids.clone(),
            dependency_hash,
            extra,
        };
        for dep in dependency_ids {
            if !locations.contains_key(&dep) {
                worklist.push(dep);
            }
        }
        locations.insert(id, location);
    }
    let index_of: BTreeMap<u32, usize> = locations
        .keys()
        .enumerate()
        .map(|(index, id)| (*id, index))
        .collect();

    let mut location_rows: Vec<Value> = Vec::with_capacity(locations.len());
    let mut by_provider: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_resource_type: BTreeMap<String, u64> = BTreeMap::new();
    for location in locations.values() {
        *by_provider.entry(location.provider.clone()).or_insert(0) += 1;
        let class = location.resource_type["class"]
            .as_str()
            .unwrap_or("")
            .to_string();
        *by_resource_type.entry(class).or_insert(0) += 1;
        let dependencies: Vec<Value> = location
            .dependency_ids
            .iter()
            .map(|dep| json!(index_of[dep]))
            .collect();
        location_rows.push(json!({
            "dependencies": dependencies,
            "dependency_hash": location.dependency_hash,
            "extra": location.extra,
            "internal_id": location.internal_id,
            "primary_key": location.primary_key,
            "provider": location.provider,
            "resource_type": location.resource_type,
        }));
    }
    let key_json: Vec<Value> = key_rows
        .iter()
        .map(|(ty, data, ids)| {
            json!({
                "key": data,
                "key_type": ty["class"],
                "locations": ids.iter().map(|id| json!(index_of[id])).collect::<Vec<_>>(),
            })
        })
        .collect();

    Ok(json!({
        "build_result_hash": build_result_hash,
        "by_provider": by_provider,
        "by_resource_type": by_resource_type,
        "format": "binary (BinaryStorageBuffer, ContentCatalogData version 2)",
        "key_count": key_json.len(),
        "keys": key_json,
        "location_count": location_rows.len(),
        "locations": location_rows,
        "locator_id": locator_id,
        "providers": providers,
    }))
}

/// Little-endian cursor over a 1.x JSON catalog buffer.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Cursor { buf, pos: 0 }
    }

    fn take(&mut self, len: usize, what: &str) -> Result<&'a [u8]> {
        let slice = self
            .buf
            .get(self.pos..self.pos.saturating_add(len))
            .ok_or_else(|| {
                mismatch(format!(
                    "JSON catalog {what}: read of {len} bytes at {} exceeds the {}-byte buffer",
                    self.pos,
                    self.buf.len()
                ))
            })?;
        self.pos += len;
        Ok(slice)
    }

    fn i32(&mut self, what: &str) -> Result<i32> {
        let b = self.take(4, what)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u8(&mut self, what: &str) -> Result<u8> {
        Ok(self.take(1, what)?[0])
    }

    fn u16(&mut self, what: &str) -> Result<u16> {
        let b = self.take(2, what)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, what: &str) -> Result<u32> {
        let b = self.take(4, what)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A 7-bit-encoded int (BinaryWriter's string length
    /// prefix encoding).
    fn varint(&mut self, what: &str) -> Result<usize> {
        let mut value: usize = 0;
        let mut shift = 0;
        loop {
            let byte = self.u8(what)?;
            value |= usize::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift > 28 {
                return Err(mismatch(format!(
                    "JSON catalog {what}: 7-bit length prefix runs past 5 bytes"
                )));
            }
        }
    }

    fn bw_string(&mut self, what: &str) -> Result<String> {
        let len = self.varint(what)?;
        let bytes = self.take(len, what)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| mismatch(format!("JSON catalog {what}: string is not valid UTF-8")))
    }

    fn finish(&self, what: &str) -> Result<()> {
        if self.pos != self.buf.len() {
            return Err(mismatch(format!(
                "JSON catalog {what}: {} of {} bytes consumed; the buffer has trailing data the recovered layout does not explain",
                self.pos,
                self.buf.len()
            )));
        }
        Ok(())
    }
}

fn json_str<'a>(object: &'a Value, field: &str) -> Result<&'a str> {
    object[field].as_str().ok_or_else(|| {
        mismatch(format!(
            "JSON catalog field {field} is missing or not a string"
        ))
    })
}

fn json_buffer(object: &Value, field: &str) -> Result<Vec<u8>> {
    let text = json_str(object, field)?;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|error| {
            mismatch(format!(
                "JSON catalog field {field} is not valid base64: {error}"
            ))
        })
}

/// One extra-data object at `offset` in the 1.x extra-data
/// buffer: a prefix byte, assembly and class strings, an
/// int32 payload byte length, and the payload.
fn json_extra_object(buf: &[u8], offset: usize) -> Result<Value> {
    let mut cursor = Cursor { buf, pos: offset };
    let prefix_byte = cursor.u8("extra data prefix")?;
    let assembly = cursor.bw_string("extra data assembly name")?;
    let class = cursor.bw_string("extra data class name")?;
    let payload_len = cursor.i32("extra data payload length")?;
    if payload_len < 0 {
        return Err(mismatch(format!(
            "JSON catalog extra data at offset {offset} has negative payload length {payload_len}"
        )));
    }
    let payload = cursor.take(payload_len as usize, "extra data payload")?;
    let data = if class
        == "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleRequestOptions"
    {
        if !payload.len().is_multiple_of(2) {
            return Err(mismatch(format!(
                "JSON catalog bundle options payload at offset {offset} has odd byte length {}",
                payload.len()
            )));
        }
        let units: Vec<u16> = payload
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let text = String::from_utf16_lossy(&units);
        serde_json::from_str(&text).map_err(|error| {
            mismatch(format!(
                "JSON catalog bundle options payload at offset {offset} is not the expected JSON: {error}"
            ))
        })?
    } else {
        json!({"payload_bytes": payload.len(), "uninterpreted": true})
    };
    Ok(json!({
        "data": data,
        "prefix_byte": prefix_byte,
        "type": {"assembly": assembly, "class": class},
    }))
}

/// Parse a JSON (Addressables 1.x) catalog into the census
/// document.
fn parse_json_catalog(text: &str) -> Result<Value> {
    let root: Value = serde_json::from_str(text).map_err(|error| {
        mismatch(format!(
            "catalog is neither a version-2 binary catalog nor a JSON catalog ({error})"
        ))
    })?;
    let locator_id = json_str(&root, "m_LocatorId")?.to_string();
    let build_result_hash = json_str(&root, "m_BuildResultHash")?.to_string();

    let provider_json = |object: &Value| -> Result<Value> {
        Ok(json!({
            "data": json_str(object, "m_Data")?,
            "id": json_str(object, "m_Id")?,
            "type": {
                "assembly": json_str(&object["m_ObjectType"], "m_AssemblyName")?,
                "class": json_str(&object["m_ObjectType"], "m_ClassName")?,
            },
        }))
    };
    let mut resource_providers: Vec<Value> = Vec::new();
    for provider in root["m_ResourceProviderData"].as_array().ok_or_else(|| {
        mismatch("JSON catalog m_ResourceProviderData is missing or not an array".to_string())
    })? {
        resource_providers.push(provider_json(provider)?);
    }
    let providers = json!({
        "instance": provider_json(&root["m_InstanceProviderData"])?,
        "resource": resource_providers,
        "scene": provider_json(&root["m_SceneProviderData"])?,
    });

    let internal_ids: Vec<String> = root["m_InternalIds"]
        .as_array()
        .ok_or_else(|| {
            mismatch("JSON catalog m_InternalIds is missing or not an array".to_string())
        })?
        .iter()
        .map(|v| v.as_str().unwrap_or("").to_string())
        .collect();
    let provider_ids: Vec<String> = root["m_ProviderIds"]
        .as_array()
        .ok_or_else(|| {
            mismatch("JSON catalog m_ProviderIds is missing or not an array".to_string())
        })?
        .iter()
        .map(|v| v.as_str().unwrap_or("").to_string())
        .collect();
    let resource_types: Vec<Value> = root["m_resourceTypes"]
        .as_array()
        .ok_or_else(|| {
            mismatch("JSON catalog m_resourceTypes is missing or not an array".to_string())
        })?
        .iter()
        .map(|t| {
            json!({
                "assembly": t["m_AssemblyName"].as_str().unwrap_or(""),
                "class": t["m_ClassName"].as_str().unwrap_or(""),
            })
        })
        .collect();
    if let Some(prefixes) = root["m_InternalIdPrefixes"].as_array()
        && !prefixes.is_empty()
    {
        return Err(mismatch(
            "JSON catalog carries m_InternalIdPrefixes; the prefix encoding is outside the recovered evidence (the seat specimen carries none)".to_string(),
        ));
    }

    // Keys: a count, then per key a type tag and payload in
    // the SerializationUtilities ObjectType layout (see the
    // module header): the tag alone fixes the payload shape.
    // Keys are kept as typed JSON values with their runtime
    // type name, so a location's primary / dependency key
    // surfaces exactly the value the catalog carries.
    let key_buf = json_buffer(&root, "m_KeyDataString")?;
    let mut cursor = Cursor::new(&key_buf);
    let key_count = cursor.i32("key count")?;
    if key_count < 0 {
        return Err(mismatch(format!(
            "JSON catalog key count is negative: {key_count}"
        )));
    }
    let mut keys: Vec<Value> = Vec::with_capacity(key_count as usize);
    let mut key_types: Vec<String> = Vec::with_capacity(key_count as usize);
    let mut key_offsets: Vec<usize> = Vec::with_capacity(key_count as usize);
    for i in 0..key_count {
        key_offsets.push(cursor.pos);
        let tag = cursor.u8("key type tag")?;
        let (key, key_type): (Value, String) = match tag {
            0 | 1 => {
                let len = cursor.i32("key length")?;
                if len < 0 {
                    return Err(mismatch(format!(
                        "JSON catalog key {i} has negative length {len}"
                    )));
                }
                let bytes = cursor.take(len as usize, "key bytes")?;
                let text = if tag == 0 {
                    String::from_utf8(bytes.to_vec())
                        .map_err(|_| mismatch(format!("JSON catalog key {i} is not valid UTF-8")))?
                } else {
                    if len % 2 != 0 {
                        return Err(mismatch(format!(
                            "JSON catalog key {i} is a Unicode string with odd byte length {len}"
                        )));
                    }
                    let units: Vec<u16> = bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16(&units).map_err(|_| {
                        mismatch(format!("JSON catalog key {i} is not valid UTF-16"))
                    })?
                };
                (json!(text), "System.String".to_string())
            }
            2 => (
                json!(cursor.u16("key uint16")?),
                "System.UInt16".to_string(),
            ),
            3 => (
                json!(cursor.u32("key uint32")?),
                "System.UInt32".to_string(),
            ),
            4 => (json!(cursor.i32("key int32")?), "System.Int32".to_string()),
            5 => {
                let len = cursor.u8("key hash128 length")?;
                let bytes = cursor.take(usize::from(len), "key hash128 bytes")?;
                let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
                    mismatch(format!("JSON catalog key {i} hash128 is not valid UTF-8"))
                })?;
                (json!(text), "UnityEngine.Hash128".to_string())
            }
            6 => {
                let len = cursor.u8("key type length")?;
                let bytes = cursor.take(usize::from(len), "key type bytes")?;
                let text = if bytes.len() == 16 {
                    // .NET Guid byte order: uint32, uint16,
                    // uint16 little-endian, then 8 raw bytes.
                    format!(
                        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
                        u16::from_le_bytes([bytes[4], bytes[5]]),
                        u16::from_le_bytes([bytes[6], bytes[7]]),
                        bytes[8],
                        bytes[9],
                        bytes[10],
                        bytes[11],
                        bytes[12],
                        bytes[13],
                        bytes[14],
                        bytes[15],
                    )
                } else {
                    String::from_utf8(bytes.to_vec()).map_err(|_| {
                        mismatch(format!(
                            "JSON catalog key {i} type payload is neither a 16-byte GUID nor UTF-8"
                        ))
                    })?
                };
                (json!(text), "System.Type".to_string())
            }
            7 => {
                let assembly_len = cursor.u8("key object assembly length")?;
                let assembly_bytes =
                    cursor.take(usize::from(assembly_len), "key object assembly")?;
                let assembly = String::from_utf8(assembly_bytes.to_vec()).map_err(|_| {
                    mismatch(format!(
                        "JSON catalog key {i} object assembly is not valid UTF-8"
                    ))
                })?;
                let class_len = cursor.u8("key object class length")?;
                let class_bytes = cursor.take(usize::from(class_len), "key object class")?;
                let class = String::from_utf8(class_bytes.to_vec()).map_err(|_| {
                    mismatch(format!(
                        "JSON catalog key {i} object class is not valid UTF-8"
                    ))
                })?;
                let payload_len = cursor.i32("key object payload length")?;
                if payload_len < 0 {
                    return Err(mismatch(format!(
                        "JSON catalog key {i} object has negative payload length {payload_len}"
                    )));
                }
                let payload = cursor.take(payload_len as usize, "key object payload")?;
                if !payload.len().is_multiple_of(2) {
                    return Err(mismatch(format!(
                        "JSON catalog key {i} object payload has odd byte length {}",
                        payload.len()
                    )));
                }
                let units: Vec<u16> = payload
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let text = String::from_utf16(&units).map_err(|_| {
                    mismatch(format!(
                        "JSON catalog key {i} object payload is not valid UTF-16"
                    ))
                })?;
                let data: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!(text));
                (
                    json!({"assembly": assembly, "class": class, "data": data}),
                    class,
                )
            }
            _ => {
                return Err(mismatch(format!(
                    "JSON catalog key {i} has type tag {tag}; the recovered layout covers ObjectType tags 0..=7 only"
                )));
            }
        };
        keys.push(key);
        key_types.push(key_type);
    }
    cursor.finish("key data")?;

    // Buckets: a count, then per bucket the key's byte
    // offset in the key buffer, an entry count, and that
    // many entry indices.
    let bucket_buf = json_buffer(&root, "m_BucketDataString")?;
    let mut cursor = Cursor::new(&bucket_buf);
    let bucket_count = cursor.i32("bucket count")?;
    if bucket_count != key_count {
        return Err(mismatch(format!(
            "JSON catalog bucket count {bucket_count} does not equal key count {key_count}"
        )));
    }
    let mut buckets: Vec<Vec<i32>> = Vec::with_capacity(bucket_count as usize);
    for i in 0..bucket_count {
        let key_offset = cursor.i32("bucket key offset")?;
        if key_offset < 0 || key_offset as usize != key_offsets[i as usize] {
            return Err(mismatch(format!(
                "JSON catalog bucket {i} names key offset {key_offset}; the key record starts at {}",
                key_offsets[i as usize]
            )));
        }
        let count = cursor.i32("bucket entry count")?;
        if count < 0 {
            return Err(mismatch(format!(
                "JSON catalog bucket {i} has negative entry count {count}"
            )));
        }
        let mut entries = Vec::with_capacity(count as usize);
        for _ in 0..count {
            entries.push(cursor.i32("bucket entry index")?);
        }
        buckets.push(entries);
    }
    cursor.finish("bucket data")?;

    // Entries: a count, then fixed 28-byte records of seven
    // int32 fields (internal-id index, provider index,
    // dependency key index, dependency key hash, extra-data
    // offset, primary key index, resource-type index).
    let entry_buf = json_buffer(&root, "m_EntryDataString")?;
    let mut cursor = Cursor::new(&entry_buf);
    let entry_count = cursor.i32("entry count")?;
    if entry_count < 0 {
        return Err(mismatch(format!(
            "JSON catalog entry count is negative: {entry_count}"
        )));
    }
    let mut entries: Vec<[i32; 7]> = Vec::with_capacity(entry_count as usize);
    for _ in 0..entry_count {
        let mut record = [0i32; 7];
        for field in record.iter_mut() {
            *field = cursor.i32("entry record")?;
        }
        entries.push(record);
    }
    cursor.finish("entry data")?;

    let extra_buf = json_buffer(&root, "m_ExtraDataString")?;
    let mut extra_cache: BTreeMap<i32, Value> = BTreeMap::new();

    let mut location_rows: Vec<Value> = Vec::with_capacity(entries.len());
    let mut by_provider: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_resource_type: BTreeMap<String, u64> = BTreeMap::new();
    for (index, record) in entries.iter().enumerate() {
        let [
            internal_id_index,
            provider_index,
            dependency_key_index,
            dependency_key_hash,
            extra_offset,
            primary_key_index,
            resource_type_index,
        ] = *record;
        let checked = |value: i32, bound: usize, what: &str| -> Result<usize> {
            if value < 0 || value as usize >= bound {
                return Err(mismatch(format!(
                    "JSON catalog entry {index} has {what} index {value}, outside 0..{bound}"
                )));
            }
            Ok(value as usize)
        };
        let internal_id =
            internal_ids[checked(internal_id_index, internal_ids.len(), "internal-id")?].clone();
        let provider =
            provider_ids[checked(provider_index, provider_ids.len(), "provider")?].clone();
        let resource_type = resource_types
            [checked(resource_type_index, resource_types.len(), "resource-type")?]
        .clone();
        let primary_key = keys[checked(primary_key_index, keys.len(), "primary-key")?].clone();
        let (dependency_key, dependencies) = if dependency_key_index < 0 {
            (Value::Null, Vec::new())
        } else {
            let dep_index = checked(dependency_key_index, keys.len(), "dependency-key")?;
            (keys[dep_index].clone(), buckets[dep_index].clone())
        };
        let extra = if extra_offset < 0 {
            Value::Null
        } else {
            if let Some(cached) = extra_cache.get(&extra_offset) {
                cached.clone()
            } else {
                let parsed = json_extra_object(&extra_buf, extra_offset as usize)?;
                extra_cache.insert(extra_offset, parsed.clone());
                parsed
            }
        };
        *by_provider.entry(provider.clone()).or_insert(0) += 1;
        *by_resource_type
            .entry(resource_type["class"].as_str().unwrap_or("").to_string())
            .or_insert(0) += 1;
        location_rows.push(json!({
            "dependencies": dependencies,
            "dependency_key": dependency_key,
            "dependency_key_hash": dependency_key_hash,
            "extra": extra,
            "internal_id": internal_id,
            "primary_key": primary_key,
            "provider": provider,
            "resource_type": resource_type,
        }));
    }
    let key_json: Vec<Value> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            json!({
                "key": key,
                "key_type": key_types[i],
                "locations": buckets[i],
            })
        })
        .collect();

    Ok(json!({
        "build_result_hash": build_result_hash,
        "by_provider": by_provider,
        "by_resource_type": by_resource_type,
        "format": "json (Addressables 1.x catalog.json)",
        "key_count": key_json.len(),
        "keys": key_json,
        "location_count": location_rows.len(),
        "locations": location_rows,
        "locator_id": locator_id,
        "providers": providers,
    }))
}

/// Resolve the target to a catalog file: the target itself
/// when it is a file, else `catalog.bin` / `catalog.json`
/// directly inside the target directory (the StreamingAssets
/// `aa` directory shape).
fn resolve_catalog(path: &Path) -> Result<PathBuf> {
    if path.is_file() {
        return Ok(path.to_path_buf());
    }
    if path.is_dir() {
        for name in ["catalog.bin", "catalog.json"] {
            let candidate = path.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        return Err(mismatch(format!(
            "no catalog.bin or catalog.json directly inside {}; point the target at the catalog file or its aa directory",
            path.display()
        )));
    }
    Err(mismatch(format!(
        "catalog target {} is neither a file nor a directory",
        path.display()
    )))
}

/// Census one Unity Addressables content catalog: the full
/// address map (keys to locations, locations to bundles).
pub fn census_addressables(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let catalog_path = resolve_catalog(&path)?;
    let subject = subject_for_file_with_bound(&catalog_path, CATALOG_BYTES_MAX).ok();
    let target_sha256 = subject.as_ref().map(|entry| entry.sha256.clone());
    let bytes = std::fs::read(&catalog_path).map_err(|error| {
        mismatch(format!(
            "cannot read catalog {}: {error}",
            catalog_path.display()
        ))
    })?;
    if bytes.len() as u64 > CATALOG_BYTES_MAX {
        return Err(mismatch(format!(
            "catalog {} is {} bytes, over the {CATALOG_BYTES_MAX}-byte bound",
            catalog_path.display(),
            bytes.len()
        )));
    }

    let is_binary = bytes.len() >= 4
        && i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            == dotnet_string_hash("ContentCatalogData");
    let document = if is_binary {
        parse_binary_catalog(&bytes)?
    } else {
        let text = String::from_utf8(bytes).map_err(|_| {
            mismatch(
                "catalog is neither a version-2 binary catalog (magic mismatch) nor UTF-8 JSON"
                    .to_string(),
            )
        })?;
        parse_json_catalog(&text)?
    };

    let (digest, retention_note) = match &target_sha256 {
        Some(sha) => match proof::retain_export(config, sha, "addressables_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        },
        None => (None, None),
    };

    let mut evidence = Evidence::new("census_addressables", "unity");
    if let Some(subject) = subject {
        evidence.subject = Some(subject);
    }
    evidence.add_finding(Finding::new(
        "addressables_census",
        Confidence::Observed,
        json!({
            "build_result_hash": document["build_result_hash"],
            "by_provider": document["by_provider"],
            "by_resource_type": document["by_resource_type"],
            "catalog_file": catalog_path.file_name().map(|n| n.to_string_lossy().into_owned()),
            "export_digest": digest,
            "format": document["format"],
            "keys": document["key_count"],
            "locations": document["location_count"],
            "locator_id": document["locator_id"],
            "target_sha256": target_sha256,
        }),
    ));
    evidence.add_finding(Finding::new(
        "address_map",
        Confidence::Observed,
        json!({
            "keys": document["keys"],
            "locations": document["locations"],
            "providers": document["providers"],
        }),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The magic is a derivation, not a copied constant:
    /// the .NET string hash of "ContentCatalogData" must
    /// reproduce the value both real specimens carry.
    #[test]
    fn dotnet_hash_reproduces_the_catalog_magic() {
        assert_eq!(dotnet_string_hash("ContentCatalogData"), 0x0de3_8942);
    }

    struct Builder {
        buf: Vec<u8>,
    }

    impl Builder {
        fn new() -> Self {
            Builder { buf: Vec::new() }
        }

        fn pos(&self) -> u32 {
            self.buf.len() as u32
        }

        fn w_u32(&mut self, value: u32) -> u32 {
            let at = self.pos();
            self.buf.extend_from_slice(&value.to_le_bytes());
            at
        }

        fn w_i32(&mut self, value: i32) -> u32 {
            self.w_u32(value as u32)
        }

        fn patch_u32(&mut self, at: u32, value: u32) {
            let at = at as usize;
            self.buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }

        fn w_string(&mut self, text: &str) -> u32 {
            self.w_u32(text.len() as u32);
            let id = self.pos();
            self.buf.extend_from_slice(text.as_bytes());
            id
        }

        /// A separator-joined dynamic string, laid out as
        /// the writer emits it: nodes are written in segment
        /// order (the recursion writes earlier segments
        /// first), the returned id is the LAST segment's
        /// node, and each node's next id points back to the
        /// previous segment's node.
        fn w_dynamic(&mut self, text: &str, separator: char) -> u32 {
            let parts: Vec<&str> = text.split(separator).collect();
            let mut segment_ids = Vec::new();
            for part in &parts {
                segment_ids.push(self.w_string(part));
            }
            let mut nodes = Vec::new();
            for id in &segment_ids {
                let node = self.pos();
                self.w_u32(*id);
                self.w_u32(NULL_ID);
                nodes.push(node);
            }
            for i in 1..nodes.len() {
                self.patch_u32(nodes[i] + 4, nodes[i - 1]);
            }
            *nodes.last().unwrap() | DYNAMIC_FLAG
        }

        fn w_type(&mut self, assembly: &str, class: &str) -> u32 {
            let assembly_id = self.w_string(assembly);
            let class_id = self.w_string(class);
            let at = self.pos();
            self.w_u32(assembly_id);
            self.w_u32(class_id);
            at
        }

        fn w_object(&mut self, type_id: u32, payload_id: u32) -> u32 {
            let at = self.pos();
            self.w_u32(type_id);
            self.w_u32(payload_id);
            at
        }

        fn w_value_array(&mut self, values: &[u32]) -> u32 {
            self.w_u32((values.len() * 4) as u32);
            let id = self.pos();
            for value in values {
                self.w_u32(*value);
            }
            id
        }

        fn w_string_key(&mut self, string_type: u32, string_id: u32, separator: u16) -> u32 {
            let payload = self.pos();
            self.w_u32(string_id);
            self.buf.extend_from_slice(&separator.to_le_bytes());
            self.buf.extend_from_slice(&[0, 0]);
            self.w_object(string_type, payload)
        }
    }

    /// A minimal version-2 binary catalog: one texture
    /// location depending on one bundle location, two keys.
    fn synthetic_binary_catalog() -> Vec<u8> {
        let mut b = Builder::new();
        for _ in 0..8 {
            b.w_u32(0); // header, patched at the end
        }
        let locator = b.w_string("TestCatalog");
        let build_hash = b.w_string("0123abcd");
        let string_type = b.w_type("mscorlib, Version=4.0.0.0", "System.String");
        let abro_type = b.w_type(
            "Unity.ResourceManager, Version=0.0.0.0",
            "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleRequestOptions",
        );
        let texture_type = b.w_type(
            "UnityEngine.CoreModule, Version=0.0.0.0",
            "UnityEngine.Texture2D",
        );
        let bundle_resource_type = b.w_type(
            "Unity.ResourceManager, Version=0.0.0.0",
            "UnityEngine.ResourceManagement.ResourceProviders.IAssetBundleResource",
        );
        let instance_id =
            b.w_string("UnityEngine.ResourceManagement.ResourceProviders.InstanceProvider");
        let instance_type = b.w_type(
            "Unity.ResourceManager, Version=0.0.0.0",
            "UnityEngine.ResourceManagement.ResourceProviders.InstanceProvider",
        );
        let instance_oid = b.pos();
        b.w_u32(instance_id);
        b.w_u32(instance_type);
        b.w_u32(NULL_ID);
        let scene_id = b.w_string("UnityEngine.ResourceManagement.ResourceProviders.SceneProvider");
        let scene_type = b.w_type(
            "Unity.ResourceManager, Version=0.0.0.0",
            "UnityEngine.ResourceManagement.ResourceProviders.SceneProvider",
        );
        let scene_oid = b.pos();
        b.w_u32(scene_id);
        b.w_u32(scene_type);
        b.w_u32(NULL_ID);
        let bundle_provider_id =
            b.w_string("UnityEngine.ResourceManagement.ResourceProviders.AssetBundleProvider");
        let bundle_provider_type = b.w_type(
            "Unity.ResourceManager, Version=0.0.0.0",
            "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleProvider",
        );
        let bundle_provider_oid = b.pos();
        b.w_u32(bundle_provider_id);
        b.w_u32(bundle_provider_type);
        b.w_u32(NULL_ID);
        let init_array = b.w_value_array(&[bundle_provider_oid]);

        // Bundle location with AssetBundleRequestOptions.
        let hash_id = b.pos();
        b.buf.extend_from_slice(&[0xAA; 16]);
        let bundle_name = b.w_dynamic("testbundle_assets_all", '_');
        let common = b.pos();
        b.buf.extend_from_slice(&0i16.to_le_bytes());
        b.buf.push(32);
        b.buf.push(0);
        b.w_i32(4);
        let abro_payload = b.pos();
        b.w_u32(hash_id);
        b.w_u32(bundle_name);
        b.w_u32(12_345);
        b.w_u32(999);
        b.w_u32(common);
        let abro_object = b.w_object(abro_type, abro_payload);
        let bundle_provider = b.w_dynamic(
            "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleProvider",
            '.',
        );
        let asset_provider = b.w_dynamic(
            "UnityEngine.ResourceManagement.ResourceProviders.BundledAssetProvider",
            '.',
        );
        let bundle_primary = b.w_string("bundles/test");
        let bundle_internal = b.w_dynamic("{RuntimePath}/StandaloneWindows64/test.bundle", '/');
        let bundle_location = b.pos();
        b.w_u32(bundle_primary);
        b.w_u32(bundle_internal);
        b.w_u32(bundle_provider);
        b.w_u32(NULL_ID);
        b.w_i32(7);
        b.w_u32(abro_object);
        b.w_u32(bundle_resource_type);

        // Asset location depending on the bundle location.
        let asset_key = b.w_dynamic("Assets/Textures/test.png", '/');
        let dependency_set = b.w_value_array(&[bundle_location]);
        let asset_location = b.pos();
        b.w_u32(asset_key);
        b.w_u32(asset_key);
        b.w_u32(asset_provider);
        b.w_u32(dependency_set);
        b.w_i32(3);
        b.w_u32(NULL_ID);
        b.w_u32(texture_type);

        // Keys: the asset's primary key, and a label key
        // covering both locations.
        let key_one = b.w_string_key(string_type, asset_key, u16::from(b'/'));
        let label = b.w_string("label1");
        let key_two = b.w_string_key(string_type, label, 0);
        let set_one = b.w_value_array(&[asset_location]);
        let set_two = b.w_value_array(&[asset_location, bundle_location]);
        b.w_u32(16);
        let keys_offset = b.pos();
        b.w_u32(key_one);
        b.w_u32(set_one);
        b.w_u32(key_two);
        b.w_u32(set_two);

        b.patch_u32(0, dotnet_string_hash("ContentCatalogData") as u32);
        b.patch_u32(4, 2);
        b.patch_u32(8, keys_offset);
        b.patch_u32(12, locator);
        b.patch_u32(16, instance_oid);
        b.patch_u32(20, scene_oid);
        b.patch_u32(24, init_array);
        b.patch_u32(28, build_hash);
        b.buf
    }

    #[test]
    fn binary_synthetic_catalog_decodes() {
        let document = parse_binary_catalog(&synthetic_binary_catalog()).unwrap();
        assert_eq!(document["locator_id"], "TestCatalog");
        assert_eq!(document["build_result_hash"], "0123abcd");
        assert_eq!(document["key_count"], 2);
        assert_eq!(document["location_count"], 2);
        assert_eq!(document["keys"][0]["key"], "Assets/Textures/test.png");
        assert_eq!(document["keys"][1]["key"], "label1");
        let locations = document["locations"].as_array().unwrap();
        let asset = locations
            .iter()
            .find(|l| l["primary_key"] == "Assets/Textures/test.png")
            .unwrap();
        let bundle = locations
            .iter()
            .find(|l| l["primary_key"] == "bundles/test")
            .unwrap();
        assert_eq!(asset["internal_id"], "Assets/Textures/test.png");
        assert_eq!(asset["resource_type"]["class"], "UnityEngine.Texture2D");
        assert_eq!(asset["extra"], Value::Null);
        let bundle_index = locations.iter().position(|l| l == bundle).unwrap();
        assert_eq!(asset["dependencies"], json!([bundle_index]));
        assert_eq!(
            bundle["internal_id"],
            "{RuntimePath}/StandaloneWindows64/test.bundle"
        );
        let options = &bundle["extra"]["data"];
        assert_eq!(options["hash"], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(options["bundle_name"], "testbundle_assets_all");
        assert_eq!(options["crc"], 12_345);
        assert_eq!(options["bundle_size"], 999);
        assert_eq!(options["use_crc_for_cached_bundle"], true);
        assert_eq!(options["redirect_limit"], 32);
        assert_eq!(
            document["providers"]["resource"][0]["id"],
            "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleProvider"
        );
        // The label key covers both locations.
        assert_eq!(
            document["keys"][1]["locations"].as_array().unwrap().len(),
            2
        );
    }

    #[test]
    fn binary_bad_magic_is_refused() {
        let mut buf = synthetic_binary_catalog();
        buf[0] ^= 0xFF;
        assert!(parse_binary_catalog(&buf).is_err());
    }

    #[test]
    fn binary_wrong_version_is_refused() {
        let mut buf = synthetic_binary_catalog();
        buf[4..8].copy_from_slice(&3i32.to_le_bytes());
        assert!(parse_binary_catalog(&buf).is_err());
    }

    #[test]
    fn binary_truncated_buffer_is_refused() {
        let buf = synthetic_binary_catalog();
        assert!(parse_binary_catalog(&buf[..40]).is_err());
    }

    /// A minimal 1.x JSON catalog: one asset entry depending
    /// (by key) on one bundle entry with bundle options.
    /// `bucket_offset_fudge` plants a bucket-offset error.
    fn synthetic_json_catalog(bucket_offset_fudge: i32) -> String {
        let mut key_buf = Vec::new();
        key_buf.extend_from_slice(&2i32.to_le_bytes());
        let offset0 = key_buf.len();
        key_buf.push(0);
        key_buf.extend_from_slice(&6i32.to_le_bytes());
        key_buf.extend_from_slice(b"keyone");
        let offset1 = key_buf.len();
        key_buf.push(0);
        key_buf.extend_from_slice(&9i32.to_le_bytes());
        key_buf.extend_from_slice(b"bundlekey");

        let mut entry_buf = Vec::new();
        entry_buf.extend_from_slice(&2i32.to_le_bytes());
        for record in [[0i32, 0, 1, 4242, -1, 0, 0], [1, 1, -1, 0, 0, 1, 1]] {
            for field in record {
                entry_buf.extend_from_slice(&field.to_le_bytes());
            }
        }

        let mut bucket_buf = Vec::new();
        bucket_buf.extend_from_slice(&2i32.to_le_bytes());
        bucket_buf.extend_from_slice(&(offset0 as i32).to_le_bytes());
        bucket_buf.extend_from_slice(&1i32.to_le_bytes());
        bucket_buf.extend_from_slice(&0i32.to_le_bytes());
        bucket_buf.extend_from_slice(&((offset1 as i32) + bucket_offset_fudge).to_le_bytes());
        bucket_buf.extend_from_slice(&1i32.to_le_bytes());
        bucket_buf.extend_from_slice(&1i32.to_le_bytes());

        let mut extra_buf = Vec::new();
        extra_buf.push(7);
        let assembly =
            "Unity.ResourceManager, Version=0.0.0.0, Culture=neutral, PublicKeyToken=null";
        extra_buf.push(assembly.len() as u8);
        extra_buf.extend_from_slice(assembly.as_bytes());
        let class = "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleRequestOptions";
        extra_buf.push(class.len() as u8);
        extra_buf.extend_from_slice(class.as_bytes());
        let payload = "{\"m_Hash\":\"0123456789abcdef0123456789abcdef\",\"m_Crc\":77}";
        let units: Vec<u16> = payload.encode_utf16().collect();
        extra_buf.extend_from_slice(&((units.len() * 2) as i32).to_le_bytes());
        for unit in units {
            extra_buf.extend_from_slice(&unit.to_le_bytes());
        }

        let encode = |buf: &[u8]| base64::engine::general_purpose::STANDARD.encode(buf);
        json!({
            "m_LocatorId": "JsonCatalog",
            "m_BuildResultHash": "beef",
            "m_InstanceProviderData": {"m_Id": "ip", "m_ObjectType": {"m_AssemblyName": "A", "m_ClassName": "C"}, "m_Data": ""},
            "m_SceneProviderData": {"m_Id": "sp", "m_ObjectType": {"m_AssemblyName": "A", "m_ClassName": "C"}, "m_Data": ""},
            "m_ResourceProviderData": [{"m_Id": "rp", "m_ObjectType": {"m_AssemblyName": "A", "m_ClassName": "C"}, "m_Data": ""}],
            "m_ProviderIds": [
                "UnityEngine.ResourceManagement.ResourceProviders.BundledAssetProvider",
                "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleProvider"
            ],
            "m_InternalIds": ["Assets/keyone.png", "test.bundle"],
            "m_KeyDataString": encode(&key_buf),
            "m_BucketDataString": encode(&bucket_buf),
            "m_EntryDataString": encode(&entry_buf),
            "m_ExtraDataString": encode(&extra_buf),
            "m_resourceTypes": [
                {"m_AssemblyName": "UnityEngine.CoreModule", "m_ClassName": "UnityEngine.Texture2D"},
                {"m_AssemblyName": "Unity.ResourceManager", "m_ClassName": "UnityEngine.ResourceManagement.ResourceProviders.IAssetBundleResource"}
            ],
            "m_InternalIdPrefixes": []
        })
        .to_string()
    }

    #[test]
    fn json_synthetic_catalog_decodes() {
        let document = parse_json_catalog(&synthetic_json_catalog(0)).unwrap();
        assert_eq!(document["locator_id"], "JsonCatalog");
        assert_eq!(document["key_count"], 2);
        assert_eq!(document["location_count"], 2);
        assert_eq!(document["keys"][0]["locations"], json!([0]));
        assert_eq!(document["keys"][1]["locations"], json!([1]));
        let asset = &document["locations"][0];
        assert_eq!(asset["internal_id"], "Assets/keyone.png");
        assert_eq!(asset["primary_key"], "keyone");
        assert_eq!(asset["dependencies"], json!([1]));
        assert_eq!(asset["dependency_key"], "bundlekey");
        assert_eq!(asset["dependency_key_hash"], 4242);
        assert_eq!(asset["extra"], Value::Null);
        let bundle = &document["locations"][1];
        assert_eq!(
            bundle["extra"]["data"]["m_Hash"],
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(bundle["extra"]["data"]["m_Crc"], 77);
        assert_eq!(
            bundle["extra"]["type"]["class"],
            "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleRequestOptions"
        );
    }

    #[test]
    fn json_bucket_offset_mismatch_is_refused() {
        assert!(parse_json_catalog(&synthetic_json_catalog(1)).is_err());
    }

    #[test]
    fn json_garbage_is_refused() {
        assert!(parse_json_catalog("{not a catalog").is_err());
        assert!(parse_json_catalog("{}").is_err());
    }

    /// Assemble a JSON catalog document around caller-built
    /// key / bucket buffers (two entries, the second carrying
    /// the synthetic bundle-options extra object).
    fn json_catalog_with_buffers(key_buf: &[u8], bucket_buf: &[u8]) -> String {
        let mut entry_buf = Vec::new();
        entry_buf.extend_from_slice(&2i32.to_le_bytes());
        for record in [[0i32, 0, 8, 4242, -1, 1, 0], [1, 1, -1, 0, 0, 8, 1]] {
            for field in record {
                entry_buf.extend_from_slice(&field.to_le_bytes());
            }
        }
        let mut extra_buf = Vec::new();
        extra_buf.push(7);
        let assembly =
            "Unity.ResourceManager, Version=0.0.0.0, Culture=neutral, PublicKeyToken=null";
        extra_buf.push(assembly.len() as u8);
        extra_buf.extend_from_slice(assembly.as_bytes());
        let class = "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleRequestOptions";
        extra_buf.push(class.len() as u8);
        extra_buf.extend_from_slice(class.as_bytes());
        let payload = "{\"m_Hash\":\"0123456789abcdef0123456789abcdef\",\"m_Crc\":77}";
        let units: Vec<u16> = payload.encode_utf16().collect();
        extra_buf.extend_from_slice(&((units.len() * 2) as i32).to_le_bytes());
        for unit in units {
            extra_buf.extend_from_slice(&unit.to_le_bytes());
        }
        let encode = |buf: &[u8]| base64::engine::general_purpose::STANDARD.encode(buf);
        json!({
            "m_LocatorId": "TypedCatalog",
            "m_BuildResultHash": "beef",
            "m_InstanceProviderData": {"m_Id": "ip", "m_ObjectType": {"m_AssemblyName": "A", "m_ClassName": "C"}, "m_Data": ""},
            "m_SceneProviderData": {"m_Id": "sp", "m_ObjectType": {"m_AssemblyName": "A", "m_ClassName": "C"}, "m_Data": ""},
            "m_ResourceProviderData": [{"m_Id": "rp", "m_ObjectType": {"m_AssemblyName": "A", "m_ClassName": "C"}, "m_Data": ""}],
            "m_ProviderIds": [
                "UnityEngine.ResourceManagement.ResourceProviders.BundledAssetProvider",
                "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleProvider"
            ],
            "m_InternalIds": ["Assets/keyone.png", "test.bundle"],
            "m_KeyDataString": encode(key_buf),
            "m_BucketDataString": encode(bucket_buf),
            "m_EntryDataString": encode(&entry_buf),
            "m_ExtraDataString": encode(&extra_buf),
            "m_resourceTypes": [
                {"m_AssemblyName": "UnityEngine.CoreModule", "m_ClassName": "UnityEngine.Texture2D"},
                {"m_AssemblyName": "Unity.ResourceManager", "m_ClassName": "UnityEngine.ResourceManagement.ResourceProviders.IAssetBundleResource"}
            ],
            "m_InternalIdPrefixes": []
        })
        .to_string()
    }

    /// The typed-key catalog: nine keys covering every
    /// ObjectType tag, in the interleaved string / non-string
    /// order game #250's catalog carries (a string address, an
    /// int32 scene key, a string GUID, ...). Returns the
    /// document plus the key offsets the bucket buffer must
    /// name.
    fn synthetic_json_typed_catalog() -> String {
        let mut key_buf = Vec::new();
        key_buf.extend_from_slice(&9i32.to_le_bytes());
        let mut offsets: Vec<i32> = Vec::new();
        offsets.push(key_buf.len() as i32);
        key_buf.push(0);
        key_buf.extend_from_slice(&7i32.to_le_bytes());
        key_buf.extend_from_slice(b"address");
        offsets.push(key_buf.len() as i32);
        key_buf.push(4);
        key_buf.extend_from_slice(&(-7i32).to_le_bytes());
        offsets.push(key_buf.len() as i32);
        key_buf.push(1);
        let unicode_units: Vec<u16> = "caf\u{e9}".encode_utf16().collect();
        key_buf.extend_from_slice(&((unicode_units.len() * 2) as i32).to_le_bytes());
        for unit in &unicode_units {
            key_buf.extend_from_slice(&unit.to_le_bytes());
        }
        offsets.push(key_buf.len() as i32);
        key_buf.push(2);
        key_buf.extend_from_slice(&513u16.to_le_bytes());
        offsets.push(key_buf.len() as i32);
        key_buf.push(3);
        key_buf.extend_from_slice(&70_000u32.to_le_bytes());
        offsets.push(key_buf.len() as i32);
        key_buf.push(5);
        let hash = b"0123456789abcdef0123456789abcdef";
        key_buf.push(hash.len() as u8);
        key_buf.extend_from_slice(hash);
        offsets.push(key_buf.len() as i32);
        key_buf.push(6);
        let guid: [u8; 16] = [
            0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
            0x56, 0x78,
        ];
        key_buf.push(guid.len() as u8);
        key_buf.extend_from_slice(&guid);
        offsets.push(key_buf.len() as i32);
        key_buf.push(7);
        key_buf.push(4);
        key_buf.extend_from_slice(b"Asm,");
        key_buf.push(6);
        key_buf.extend_from_slice(b"My.Key");
        let object_units: Vec<u16> = "{\"count\":3}".encode_utf16().collect();
        key_buf.extend_from_slice(&((object_units.len() * 2) as i32).to_le_bytes());
        for unit in &object_units {
            key_buf.extend_from_slice(&unit.to_le_bytes());
        }
        offsets.push(key_buf.len() as i32);
        key_buf.push(0);
        key_buf.extend_from_slice(&9i32.to_le_bytes());
        key_buf.extend_from_slice(b"bundlekey");

        let mut bucket_buf = Vec::new();
        bucket_buf.extend_from_slice(&9i32.to_le_bytes());
        for (index, offset) in offsets.iter().enumerate() {
            bucket_buf.extend_from_slice(&offset.to_le_bytes());
            let entries: &[i32] = match index {
                1 => &[0],
                8 => &[0, 1],
                _ => &[],
            };
            bucket_buf.extend_from_slice(&(entries.len() as i32).to_le_bytes());
            for entry in entries {
                bucket_buf.extend_from_slice(&entry.to_le_bytes());
            }
        }
        json_catalog_with_buffers(&key_buf, &bucket_buf)
    }

    fn key_buf_of(records: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&1i32.to_le_bytes());
        buf.extend_from_slice(records);
        buf
    }

    #[test]
    fn json_typed_numeric_keys_decode() {
        let document = parse_json_catalog(&synthetic_json_typed_catalog()).unwrap();
        assert_eq!(document["key_count"], 9);
        assert_eq!(document["keys"][1]["key"], json!(-7));
        assert_eq!(document["keys"][1]["key_type"], "System.Int32");
        assert_eq!(document["keys"][3]["key"], json!(513));
        assert_eq!(document["keys"][3]["key_type"], "System.UInt16");
        assert_eq!(document["keys"][4]["key"], json!(70_000));
        assert_eq!(document["keys"][4]["key_type"], "System.UInt32");
    }

    #[test]
    fn json_typed_string_and_hash_keys_decode() {
        let document = parse_json_catalog(&synthetic_json_typed_catalog()).unwrap();
        assert_eq!(document["keys"][0]["key"], "address");
        assert_eq!(document["keys"][0]["key_type"], "System.String");
        assert_eq!(document["keys"][2]["key"], "caf\u{e9}");
        assert_eq!(document["keys"][2]["key_type"], "System.String");
        assert_eq!(
            document["keys"][5]["key"],
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(document["keys"][5]["key_type"], "UnityEngine.Hash128");
    }

    #[test]
    fn json_typed_type_and_object_keys_decode() {
        let document = parse_json_catalog(&synthetic_json_typed_catalog()).unwrap();
        assert_eq!(
            document["keys"][6]["key"],
            "12345678-1234-5678-9abc-def012345678"
        );
        assert_eq!(document["keys"][6]["key_type"], "System.Type");
        assert_eq!(document["keys"][7]["key"]["assembly"], "Asm,");
        assert_eq!(document["keys"][7]["key"]["class"], "My.Key");
        assert_eq!(document["keys"][7]["key"]["data"]["count"], 3);
        assert_eq!(document["keys"][7]["key_type"], "My.Key");
    }

    #[test]
    fn json_typed_keys_surface_in_locations() {
        // Planted control: the bucket offsets in the fixture
        // land on the typed records only if each payload is
        // consumed at its exact width — an int32 key misread
        // as a string desynchronises every later offset and
        // the bucket cross-check refuses the catalog.
        let document = parse_json_catalog(&synthetic_json_typed_catalog()).unwrap();
        assert_eq!(document["location_count"], 2);
        let asset = &document["locations"][0];
        assert_eq!(asset["primary_key"], json!(-7));
        assert_eq!(asset["dependency_key"], "bundlekey");
        assert_eq!(asset["dependencies"], json!([0, 1]));
        let bundle = &document["locations"][1];
        assert_eq!(bundle["primary_key"], "bundlekey");
        assert_eq!(bundle["dependency_key"], Value::Null);
        assert_eq!(document["keys"][1]["locations"], json!([0]));
        assert_eq!(document["keys"][8]["locations"], json!([0, 1]));
    }

    #[test]
    fn json_unknown_key_tag_is_refused() {
        let catalog = json_catalog_with_buffers(&key_buf_of(&[8, 0, 0, 0, 0]), &[]);
        let error = parse_json_catalog(&catalog).unwrap_err();
        assert!(error.message.contains("type tag 8"), "{}", error.message);
    }

    #[test]
    fn json_truncated_int32_key_is_refused() {
        let catalog = json_catalog_with_buffers(&key_buf_of(&[4, 1, 2]), &[]);
        assert!(parse_json_catalog(&catalog).is_err());
    }

    #[test]
    fn json_hash128_key_overrun_is_refused() {
        let mut records = vec![5u8, 32];
        records.extend_from_slice(b"abcd");
        let catalog = json_catalog_with_buffers(&key_buf_of(&records), &[]);
        assert!(parse_json_catalog(&catalog).is_err());
    }

    #[test]
    fn json_unicode_key_odd_length_is_refused() {
        let mut records = vec![1u8];
        records.extend_from_slice(&3i32.to_le_bytes());
        records.extend_from_slice(b"abc");
        let catalog = json_catalog_with_buffers(&key_buf_of(&records), &[]);
        assert!(parse_json_catalog(&catalog).is_err());
    }
}
