//! The versioned construction-spec schema shared by the
//! IL2CPP crypto-construction census (which EMITS specs)
//! and the blob-set decryptor (which CONSUMES them).
//!
//! BLOCH: origin_lane=ntranch (proving-ground harvest),
//! content_label=sfw for the mechanism — a generic cipher
//! construction description for public-format Unity
//! containers; the schema carries cipher parameters and
//! key/IV assembly structure only. Key material enters a
//! spec only as values an operator (or the census, from
//! evidenced sources) supplies at call time; no title's
//! values, names or constants appear in this module.
//!
//! Schema `fathom-crypto-construction/1`:
//!
//! ```json
//! {
//!   "schema": "fathom-crypto-construction/1",
//!   "complete": true,
//!   "cipher": {
//!     "algorithm": "Rijndael",
//!     "key_size_bits": 256,
//!     "block_size_bits": 256,
//!     "mode": "CBC",
//!     "padding": "PKCS7"
//!   },
//!   "key": { "encoding": "utf8", "parts": [PART, ...] },
//!   "iv":  { "encoding": "utf8", "parts": [PART, ...] }
//! }
//! ```
//!
//! A PART is one ordered piece of the assembled string;
//! the assembled bytes are the UTF-8 encoding of the
//! concatenation of the parts' values, in order:
//!
//! - `{"kind": "literal", "value": "..."}` — a literal
//!   fragment;
//! - `{"kind": "const_field", "declaring_type": "...",
//!   "field": "...", "value": "..."}` — a const string
//!   field on a named type;
//! - `{"kind": "resources_asset_string", "source_type":
//!   "...", "source_field": "...", "value": "..."}` — a
//!   string field of a named Resources-loaded asset type,
//!   its value read from the serialized asset.
//!
//! FAIL-CLOSED contract: a spec is decryptable only when
//! `complete` is true AND every part carries a resolved
//! `value` AND the assembled key length equals
//! key_size_bits / 8 AND the assembled IV length equals
//! block_size_bits / 8. [`parse_spec`] enforces all of it
//! and names the failing element; the decrypt verb refuses
//! on any failure before touching a file, and the census
//! marks its own output `"complete": false` (with a
//! `missing` list naming each unevidenced element) whenever
//! it cannot evidence the full construction — an incomplete
//! spec is a report, never a decrypt input.

use serde_json::Value;

/// The only schema version this module reads or writes.
pub const SPEC_SCHEMA: &str = "fathom-crypto-construction/1";

/// Part kinds, in schema order.
pub const PART_KINDS: [&str; 3] = ["literal", "const_field", "resources_asset_string"];

/// A fully validated, decryptable construction: the
/// assembled key and IV bytes plus the cipher parameters
/// they were validated against.
#[derive(Debug, Clone, PartialEq)]
pub struct Construction {
    pub block_size_bits: usize,
    pub iv: Vec<u8>,
    pub key: Vec<u8>,
    pub key_size_bits: usize,
}

fn named(message: String) -> String {
    message
}

/// Validate one assembly (`key` or `iv`): encoding, parts,
/// resolved values, and the exact assembled byte length.
/// Returns the assembled bytes or a message naming the
/// failing element.
fn assemble(spec: &Value, which: &str, expected_bytes: usize) -> Result<Vec<u8>, String> {
    let assembly = spec
        .get(which)
        .and_then(Value::as_object)
        .ok_or_else(|| named(format!("spec.{which} is missing or not an object")))?;
    match assembly.get("encoding").and_then(Value::as_str) {
        Some("utf8") => {}
        other => {
            return Err(named(format!(
                "spec.{which}.encoding must be \"utf8\", found {other:?}"
            )));
        }
    }
    let parts = assembly
        .get("parts")
        .and_then(Value::as_array)
        .ok_or_else(|| named(format!("spec.{which}.parts is missing or not an array")))?;
    if parts.is_empty() {
        return Err(named(format!("spec.{which}.parts is empty")));
    }
    let mut assembled = String::new();
    for (index, part) in parts.iter().enumerate() {
        let kind = part.get("kind").and_then(Value::as_str).unwrap_or("");
        if !PART_KINDS.contains(&kind) {
            return Err(named(format!(
                "spec.{which}.parts[{index}].kind {kind:?} is not one of {PART_KINDS:?}"
            )));
        }
        if kind == "const_field" {
            for field in ["declaring_type", "field"] {
                if part.get(field).and_then(Value::as_str).is_none() {
                    return Err(named(format!(
                        "spec.{which}.parts[{index}] (const_field) is missing {field}"
                    )));
                }
            }
        }
        if kind == "resources_asset_string" {
            for field in ["source_type", "source_field"] {
                if part.get(field).and_then(Value::as_str).is_none() {
                    return Err(named(format!(
                        "spec.{which}.parts[{index}] (resources_asset_string) is missing {field}"
                    )));
                }
            }
        }
        match part.get("value").and_then(Value::as_str) {
            Some(value) => assembled.push_str(value),
            None => {
                return Err(named(format!(
                    "spec_incomplete: spec.{which}.parts[{index}] ({kind}) carries no resolved value"
                )));
            }
        }
    }
    let bytes = assembled.into_bytes();
    if bytes.len() != expected_bytes {
        return Err(named(format!(
            "spec.{which} assembles to {} bytes, but the cipher parameters require exactly {expected_bytes}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Parse and fully validate a construction spec. On
/// success the spec is decryptable as-is; on failure the
/// error message names the exact element that failed —
/// the decrypt verb surfaces it as a whole-call refusal.
pub fn parse_spec(spec: &Value) -> Result<Construction, String> {
    let object = spec
        .as_object()
        .ok_or_else(|| named("spec is not a JSON object".to_string()))?;
    match object.get("schema").and_then(Value::as_str) {
        Some(SPEC_SCHEMA) => {}
        other => {
            return Err(named(format!(
                "spec.schema must be {SPEC_SCHEMA:?}, found {other:?}"
            )));
        }
    }
    match object.get("complete").and_then(Value::as_bool) {
        Some(true) => {}
        _ => {
            let missing = object
                .get("missing")
                .and_then(Value::as_array)
                .map(|rows| {
                    rows.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            return Err(named(format!(
                "spec_incomplete: spec.complete is not true{}",
                if missing.is_empty() {
                    String::new()
                } else {
                    format!(" (missing: {missing})")
                }
            )));
        }
    }
    let cipher = object
        .get("cipher")
        .and_then(Value::as_object)
        .ok_or_else(|| named("spec.cipher is missing or not an object".to_string()))?;
    match cipher.get("algorithm").and_then(Value::as_str) {
        Some("Rijndael") => {}
        other => {
            return Err(named(format!(
                "spec.cipher.algorithm must be \"Rijndael\", found {other:?}"
            )));
        }
    }
    let size = |name: &str| -> Result<usize, String> {
        match cipher.get(name).and_then(Value::as_u64) {
            Some(value) if [128, 192, 256].contains(&value) => Ok(value as usize),
            other => Err(named(format!(
                "spec.cipher.{name} must be one of 128, 192, 256, found {other:?}"
            ))),
        }
    };
    let key_size_bits = size("key_size_bits")?;
    let block_size_bits = size("block_size_bits")?;
    match cipher.get("mode").and_then(Value::as_str) {
        Some("CBC") => {}
        other => {
            return Err(named(format!(
                "spec.cipher.mode must be \"CBC\", found {other:?}"
            )));
        }
    }
    match cipher.get("padding").and_then(Value::as_str) {
        Some("PKCS7") => {}
        other => {
            return Err(named(format!(
                "spec.cipher.padding must be \"PKCS7\", found {other:?}"
            )));
        }
    }
    let key = assemble(spec, "key", key_size_bits / 8)?;
    let iv = assemble(spec, "iv", block_size_bits / 8)?;
    Ok(Construction {
        block_size_bits,
        iv,
        key,
        key_size_bits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn complete_spec() -> Value {
        json!({
            "schema": SPEC_SCHEMA,
            "complete": true,
            "cipher": {
                "algorithm": "Rijndael",
                "key_size_bits": 256,
                "block_size_bits": 256,
                "mode": "CBC",
                "padding": "PKCS7"
            },
            "key": {"encoding": "utf8", "parts": [
                {"kind": "resources_asset_string", "source_type": "T", "source_field": "y", "value": "0123456789abcdefg"},
                {"kind": "const_field", "declaring_type": "U", "field": "_K", "value": "0123456789abcde"}
            ]},
            "iv": {"encoding": "utf8", "parts": [
                {"kind": "resources_asset_string", "source_type": "T", "source_field": "x", "value": "0123456789abcdef"},
                {"kind": "const_field", "declaring_type": "U", "field": "_IV", "value": "0123456789abcdef"}
            ]}
        })
    }

    #[test]
    fn validation_complete_spec_parses_and_assembles() {
        let construction = parse_spec(&complete_spec()).unwrap();
        assert_eq!(construction.key.len(), 32);
        assert_eq!(construction.iv.len(), 32);
        assert_eq!(construction.key_size_bits, 256);
        assert_eq!(construction.block_size_bits, 256);
        assert_eq!(&construction.key[..17], b"0123456789abcdefg");
        assert_eq!(&construction.iv[..16], b"0123456789abcdef");
    }

    #[test]
    fn adversarial_incomplete_spec_refused_by_name() {
        let mut spec = complete_spec();
        spec["complete"] = json!(false);
        spec["missing"] = json!(["cipher.mode"]);
        let err = parse_spec(&spec).unwrap_err();
        assert!(err.contains("spec_incomplete"), "{err}");
        assert!(err.contains("cipher.mode"), "{err}");
    }

    #[test]
    fn adversarial_unresolved_part_refused_by_name() {
        let mut spec = complete_spec();
        spec["key"]["parts"][0]
            .as_object_mut()
            .unwrap()
            .remove("value");
        let err = parse_spec(&spec).unwrap_err();
        assert!(err.contains("spec_incomplete"), "{err}");
        assert!(err.contains("key.parts[0]"), "{err}");
    }

    #[test]
    fn adversarial_wrong_assembly_length_refused() {
        let mut spec = complete_spec();
        spec["iv"]["parts"][1]["value"] = json!("short");
        let err = parse_spec(&spec).unwrap_err();
        assert!(err.contains("spec.iv assembles to"), "{err}");
    }

    #[test]
    fn adversarial_wrong_schema_and_mode_refused() {
        let mut spec = complete_spec();
        spec["schema"] = json!("other/9");
        assert!(parse_spec(&spec).unwrap_err().contains("spec.schema"));
        let mut spec = complete_spec();
        spec["cipher"]["mode"] = json!("ECB");
        assert!(parse_spec(&spec).unwrap_err().contains("cipher.mode"));
    }
}
