//! Sirenix Odin binary serialization stream reader.
//!
//! Odin's `SerializationData.SerializedBytes` (format
//! Binary) is a self-describing entry stream: each entry
//! is a one-byte `BinaryEntryType` tag, an optional name
//! (for the named variants), and a payload. Reference and
//! struct nodes carry a type entry (a registered type
//! name, a back-reference to a registered type id, or
//! null) and, for reference nodes, an i32 node id; their
//! members follow until `EndOfNode`. Arrays announce an
//! i64 element count, carry that many unnamed entries,
//! and close with `EndOfArray`. The stream ends at
//! buffer exhaustion or an explicit `EndOfStream` byte.
//!
//! The reader is written from the format as implemented
//! by Sirenix's own `BinaryDataReader` (decompiled from a
//! shipped title's `Sirenix.Serialization.dll` during the
//! 2026-12-05 tooling-gaps tranche) and refuses loudly —
//! never a partial tree — on truncation, an unregistered
//! type id, a misplaced marker, a duplicate member name,
//! or trailing bytes. Primitive arrays do not carry their
//! element type in the stream, so they are reported as
//! counted raw bytes (hex), never reinterpreted. Floats
//! are emitted in fathom's canonical IEEE-bit form
//! (`{"@r4": hex}` / `{"@r8": hex}`), the same encoding
//! the MonoBehaviour expander uses.

use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const DEPTH_MAX: usize = 128;
const ENTRIES_MAX: usize = 1_000_000;

struct OdinReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    types: BTreeMap<i32, String>,
    entries: usize,
}

/// Parse one complete Odin binary stream (the contents
/// of a `SerializedBytes` field) into a JSON tree. The
/// stream's root members become a JSON object; a stream
/// holding a single unnamed root value yields that value.
pub fn parse_odin_stream(bytes: &[u8]) -> Result<Value, String> {
    if bytes.is_empty() {
        return Err("odin stream is empty".to_string());
    }
    let mut reader = OdinReader {
        bytes,
        pos: 0,
        types: BTreeMap::new(),
        entries: 0,
    };
    let mut members = Map::new();
    let mut single: Option<Value> = None;
    while reader.pos < bytes.len() {
        if bytes[reader.pos] == 49 {
            reader.pos += 1;
            if reader.pos != bytes.len() {
                return Err("odin stream has trailing bytes after EndOfStream".to_string());
            }
            break;
        }
        let (name, value) = reader.entry(0)?;
        match name {
            Some(name) => {
                if single.is_some() {
                    return Err("odin stream mixes a root value with named members".to_string());
                }
                if members.insert(name.clone(), value).is_some() {
                    return Err(format!("odin stream repeats root member {name:?}"));
                }
            }
            None => {
                if single.is_some() || !members.is_empty() {
                    return Err("odin stream holds more than one unnamed root entry".to_string());
                }
                single = Some(value);
            }
        }
    }
    if !members.is_empty() {
        return Ok(Value::Object(members));
    }
    single.ok_or_else(|| "odin stream holds no entries".to_string())
}

impl OdinReader<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8], String> {
        let end = self
            .pos
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| "odin stream ends inside an entry payload".to_string())?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn i32(&mut self) -> Result<i32, String> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn i64(&mut self) -> Result<i64, String> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    /// Odin's string encoding: a flag byte (0 = one byte
    /// per char, otherwise UTF-16LE), an i32 char count,
    /// then the char bytes.
    fn string_value(&mut self) -> Result<String, String> {
        let wide = self.byte()? != 0;
        let count = self.i32()?;
        if count < 0 {
            return Err(format!(
                "odin string declares a negative char count {count}"
            ));
        }
        let count = count as usize;
        if wide {
            let raw = self.take(count.checked_mul(2).ok_or("odin string size overflows")?)?;
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();
            String::from_utf16(&units).map_err(|_| "odin string is not valid UTF-16".to_string())
        } else {
            let raw = self.take(count)?;
            Ok(raw.iter().map(|byte| *byte as char).collect())
        }
    }

    /// A node start's type entry: TypeName (register),
    /// TypeID (look up), or UnnamedNull (no type).
    fn type_entry(&mut self) -> Result<Option<String>, String> {
        match self.byte()? {
            47 => {
                let id = self.i32()?;
                let name = self.string_value()?;
                if let Some(existing) = self.types.get(&id)
                    && *existing != name
                {
                    return Err(format!(
                        "odin type id {id} re-registered as {name:?} (was {existing:?})"
                    ));
                }
                self.types.insert(id, name.clone());
                Ok(Some(name))
            }
            48 => {
                let id = self.i32()?;
                self.types
                    .get(&id)
                    .cloned()
                    .map(Some)
                    .ok_or_else(|| format!("odin type id {id} used before registration"))
            }
            46 => Ok(None),
            other => Err(format!(
                "odin node start carries entry byte {other}, not a type entry"
            )),
        }
    }

    /// Parse one entry: returns its name (for named
    /// variants) and its value.
    fn entry(&mut self, depth: usize) -> Result<(Option<String>, Value), String> {
        if depth > DEPTH_MAX {
            return Err("odin stream nesting exceeds the depth bound".to_string());
        }
        self.entries += 1;
        if self.entries > ENTRIES_MAX {
            return Err("odin stream exceeds the entry bound".to_string());
        }
        let tag = self.byte()?;
        let named = |reader: &mut Self| -> Result<Option<String>, String> {
            Ok(Some(reader.string_value()?))
        };
        match tag {
            1 | 2 => {
                let name = if tag == 1 { named(self)? } else { None };
                Ok((name, self.node(depth, true)?))
            }
            3 | 4 => {
                let name = if tag == 3 { named(self)? } else { None };
                Ok((name, self.node(depth, false)?))
            }
            6 => Ok((None, self.array(depth)?)),
            8 => Ok((None, self.primitive_array()?)),
            9 | 10 => {
                let name = if tag == 9 { named(self)? } else { None };
                Ok((name, json!({"@ref": self.i32()?})))
            }
            11 | 12 => {
                let name = if tag == 11 { named(self)? } else { None };
                Ok((name, json!({"@extref": {"index": self.i32()?}})))
            }
            13 | 14 => {
                let name = if tag == 13 { named(self)? } else { None };
                let raw = self.take(16)?.to_vec();
                Ok((name, json!({"@extref": {"guid": guid_string(&raw)}})))
            }
            50 | 51 => {
                let name = if tag == 50 { named(self)? } else { None };
                let id = self.string_value()?;
                Ok((name, json!({"@extref": {"id": id}})))
            }
            47 | 48 => Err("odin type entry appears outside a node start".to_string()),
            5 | 7 | 49 => Err(format!(
                "odin stream marker {tag} appears where an entry was expected"
            )),
            0 => Err("odin stream holds the invalid entry byte 0".to_string()),
            15..=45 => {
                let name = if tag % 2 == 1 { named(self)? } else { None };
                let value = self.primitive(tag)?;
                Ok((name, value))
            }
            46 => Ok((None, Value::Null)),
            _ => Err(format!("odin stream holds unknown entry byte {tag}")),
        }
    }

    fn node(&mut self, depth: usize, reference: bool) -> Result<Value, String> {
        let type_name = self.type_entry()?;
        let mut out = Map::new();
        out.insert(
            "@type".to_string(),
            type_name.map_or(Value::Null, Value::String),
        );
        if reference {
            let id = self.i32()?;
            out.insert("@id".to_string(), json!(id));
        }
        // A node's content is a positional entry sequence:
        // named entries are its members, unnamed entries
        // are positional content (a dictionary's entry
        // array sits beside its named "comparer" member
        // exactly this way). Unnamed content is collected
        // under "@entries", never dropped or renamed.
        let mut entries: Vec<Value> = Vec::new();
        loop {
            if self.pos >= self.bytes.len() {
                return Err("odin stream ends inside a node".to_string());
            }
            if self.bytes[self.pos] == 5 {
                self.pos += 1;
                if !entries.is_empty() {
                    out.insert("@entries".to_string(), Value::Array(entries));
                }
                return Ok(Value::Object(out));
            }
            let (name, value) = self.entry(depth + 1)?;
            match name {
                Some(name) => {
                    if out.insert(name.clone(), value).is_some() {
                        return Err(format!("odin node repeats member {name:?}"));
                    }
                }
                None => entries.push(value),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, String> {
        let length = self.i64()?;
        if length < 0 {
            return Err(format!("odin array declares a negative length {length}"));
        }
        if length as usize > self.bytes.len() - self.pos {
            return Err(format!(
                "odin array declares {length} elements with only {} stream bytes left",
                self.bytes.len() - self.pos
            ));
        }
        let mut items = Vec::with_capacity(length as usize);
        for _ in 0..length {
            let (name, value) = self.entry(depth + 1)?;
            if name.is_some() {
                return Err("odin array element carries a name".to_string());
            }
            items.push(value);
        }
        if self.byte()? != 7 {
            return Err("odin array is not closed by EndOfArray".to_string());
        }
        Ok(Value::Array(items))
    }

    fn primitive_array(&mut self) -> Result<Value, String> {
        let count = self.i32()?;
        let elem_size = self.i32()?;
        if count < 0 || elem_size < 0 {
            return Err(format!(
                "odin primitive array declares count {count} / element size {elem_size}"
            ));
        }
        let total = (count as usize)
            .checked_mul(elem_size as usize)
            .ok_or("odin primitive array size overflows")?;
        let raw = self.take(total)?;
        Ok(json!({
            "@primarray": {
                "count": count,
                "elem_size": elem_size,
                "hex": hex_encode(raw),
            }
        }))
    }

    /// Primitive payloads, tag 15..=45 (odd = named,
    /// even = unnamed; pairs run SByte..Null — sixteen
    /// kinds, indices 0..=15).
    fn primitive(&mut self, tag: u8) -> Result<Value, String> {
        match (tag - 15) / 2 {
            0 => Ok(json!(i8::from_le_bytes(self.take(1)?.try_into().unwrap()))),
            1 => Ok(json!(self.take(1)?[0])),
            2 => Ok(json!(i16::from_le_bytes(self.take(2)?.try_into().unwrap()))),
            3 => Ok(json!(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))),
            4 => Ok(json!(self.i32()?)),
            5 => Ok(json!(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))),
            6 => Ok(json!(self.i64()?)),
            7 => Ok(json!(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))),
            8 => Ok(
                json!({"@r4": format!("{:08x}", f32::from_le_bytes(self.take(4)?.try_into().unwrap()).to_bits())}),
            ),
            9 => Ok(
                json!({"@r8": format!("{:016x}", f64::from_le_bytes(self.take(8)?.try_into().unwrap()).to_bits())}),
            ),
            10 => Ok(json!({"@decimal": hex_encode(self.take(16)?)})),
            11 => Ok(json!(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))),
            12 => Ok(Value::String(self.string_value()?)),
            13 => Ok(Value::String(guid_string(self.take(16)?))),
            14 => Ok(Value::Bool(self.byte()? != 0)),
            // Kind 15 is Null: the named form is tag 45 (the
            // unnamed form, tag 46, is answered by the caller).
            // It carries no payload bytes.
            15 => Ok(Value::Null),
            other => Err(format!(
                "odin primitive tag {tag} maps to primitive kind {other}, which this reader does not implement"
            )),
        }
    }
}

/// .NET Guid layout: u32 LE, two u16 LE, then 8 raw bytes.
fn guid_string(raw: &[u8]) -> String {
    let a = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let b = u16::from_le_bytes(raw[4..6].try_into().unwrap());
    let c = u16::from_le_bytes(raw[6..8].try_into().unwrap());
    format!(
        "{a:08x}-{b:04x}-{c:04x}-{:02x}{:02x}-{}",
        raw[8],
        raw[9],
        hex_encode(&raw[10..16])
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::parse_odin_stream;
    use serde_json::json;

    /// The shape of the real streams found in Bunny Quota
    /// Struggles' dialogue definitions: a named reference
    /// node whose Dictionary`2 type registers once, whose
    /// comparer is a nested reference node, and whose
    /// contents are an empty array — written here byte by
    /// byte from the format, as the positive control.
    fn dictionary_node(name: &str, type_id: i32, node_id: i32, first: bool) -> Vec<u8> {
        let mut out = vec![1_u8]; // NamedStartOfReferenceNode
        out.push(0); // name: one byte per char
        out.extend_from_slice(&(name.len() as i32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        if first {
            out.push(47); // TypeName
            out.extend_from_slice(&type_id.to_le_bytes());
            let type_name = "System.Collections.Generic.Dictionary`2[[System.String, mscorlib],[System.Single, mscorlib]], mscorlib";
            out.push(0);
            out.extend_from_slice(&(type_name.len() as i32).to_le_bytes());
            out.extend_from_slice(type_name.as_bytes());
        } else {
            out.push(48); // TypeID
            out.extend_from_slice(&type_id.to_le_bytes());
        }
        out.extend_from_slice(&node_id.to_le_bytes());
        // "comparer" reference node, GenericEqualityComparer, node id +1, empty.
        out.push(1);
        out.push(0);
        out.extend_from_slice(&8_i32.to_le_bytes());
        out.extend_from_slice(b"comparer");
        out.push(47);
        out.extend_from_slice(&77_i32.to_le_bytes());
        let comparer =
            "System.Collections.Generic.GenericEqualityComparer`1[[System.String, mscorlib]]";
        out.push(0);
        out.extend_from_slice(&(comparer.len() as i32).to_le_bytes());
        out.extend_from_slice(comparer.as_bytes());
        out.extend_from_slice(&(node_id + 1).to_le_bytes());
        out.push(5); // EndOfNode (comparer)
        // The dictionary entries array: length 0, EndOfArray.
        out.push(6);
        out.extend_from_slice(&0_i64.to_le_bytes());
        out.push(7);
        out.push(5); // EndOfNode (dictionary)
        out
    }

    #[test]
    fn decodes_the_real_two_dictionary_stream_shape() {
        let mut stream = dictionary_node("costumeMap", 0, 0, true);
        // Second dictionary reuses the comparer through an
        // internal reference instead of a fresh node.
        let mut second = dictionary_node("poseMap", 0, 2, false);
        // Patch the second node's comparer node into an
        // internal reference: find the second "comparer"
        // segment and replace it — simpler: rebuild by hand.
        second.clear();
        second.push(1);
        second.push(0);
        second.extend_from_slice(&7_i32.to_le_bytes());
        second.extend_from_slice(b"poseMap");
        second.push(48);
        second.extend_from_slice(&0_i32.to_le_bytes());
        second.extend_from_slice(&2_i32.to_le_bytes());
        second.push(9); // NamedInternalReference
        second.push(0);
        second.extend_from_slice(&8_i32.to_le_bytes());
        second.extend_from_slice(b"comparer");
        second.extend_from_slice(&1_i32.to_le_bytes());
        second.push(6);
        second.extend_from_slice(&0_i64.to_le_bytes());
        second.push(7);
        second.push(5);
        stream.extend_from_slice(&second);
        let tree = parse_odin_stream(&stream).unwrap();
        let costume = &tree["costumeMap"];
        assert_eq!(costume["@id"], json!(0));
        assert!(costume["@type"].as_str().unwrap().contains("Dictionary`2"));
        assert_eq!(costume["comparer"]["@id"], json!(1));
        assert_eq!(costume["@entries"], json!([[]]));
        assert_eq!(tree["poseMap"]["comparer"], json!({"@ref": 1}));
    }

    #[test]
    fn decodes_a_named_null_primitive() {
        // Tag 45 is the named form of primitive kind 15
        // (Null): a name and no payload. #398's Odin data
        // carries this entry; before the cure it reached an
        // unreachable!() and killed the whole expansion.
        let mut stream = Vec::new();
        stream.push(45);
        stream.push(0);
        stream.extend_from_slice(&4_i32.to_le_bytes());
        stream.extend_from_slice(b"none");
        let tree = parse_odin_stream(&stream).unwrap();
        assert_eq!(tree["none"], json!(null));
    }

    #[test]
    fn adversarial_odin_streams_refuse_by_name() {
        // A named Null whose name overruns the stream.
        let mut truncated = Vec::new();
        truncated.push(45);
        truncated.push(0);
        truncated.extend_from_slice(&40_i32.to_le_bytes());
        truncated.extend_from_slice(b"no");
        assert!(parse_odin_stream(&truncated).is_err());
        // An entry byte outside every known range.
        assert!(parse_odin_stream(&[99]).is_err());
    }

    #[test]
    fn decodes_named_primitives_with_canonical_floats() {
        let mut stream = Vec::new();
        // Named Float "speed" = 2.5 (bits 0x40200000).
        stream.push(31);
        stream.push(0);
        stream.extend_from_slice(&5_i32.to_le_bytes());
        stream.extend_from_slice(b"speed");
        stream.extend_from_slice(&2.5_f32.to_le_bytes());
        // Named Int "count" = -7.
        stream.push(23);
        stream.push(0);
        stream.extend_from_slice(&5_i32.to_le_bytes());
        stream.extend_from_slice(b"count");
        stream.extend_from_slice(&(-7_i32).to_le_bytes());
        // Named String "label" = "hi".
        stream.push(39);
        stream.push(0);
        stream.extend_from_slice(&5_i32.to_le_bytes());
        stream.extend_from_slice(b"label");
        stream.push(0);
        stream.extend_from_slice(&2_i32.to_le_bytes());
        stream.extend_from_slice(b"hi");
        let tree = parse_odin_stream(&stream).unwrap();
        assert_eq!(tree["speed"], json!({"@r4": "40200000"}));
        assert_eq!(tree["count"], json!(-7));
        assert_eq!(tree["label"], json!("hi"));
    }

    #[test]
    fn refuses_truncation_bad_type_and_trailing_bytes() {
        assert!(parse_odin_stream(&[1, 0, 3]).is_err());
        // TypeID before registration.
        let mut bad = vec![2_u8];
        bad.push(48);
        bad.extend_from_slice(&9_i32.to_le_bytes());
        bad.extend_from_slice(&0_i32.to_le_bytes());
        bad.push(5);
        assert!(parse_odin_stream(&bad).is_err());
        // Trailing garbage after a complete member.
        let mut trailing = vec![46_u8];
        trailing.push(46);
        let err = parse_odin_stream(&trailing).unwrap_err();
        assert!(err.contains("more than one unnamed"), "{err}");
        assert!(parse_odin_stream(&[]).is_err());
        assert!(parse_odin_stream(&[200]).is_err());
    }
}
