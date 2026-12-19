//! Estate patch-script format (Cheat Engine programme
//! design §1 #9 / §2, lane L6): the clean-room equivalent
//! of CE's AA script model, reduced to its inspectable
//! core. A patch script is **data, never code**: a named
//! set of byte patches, each binding a site (resolved
//! against a live seat target by the observe tools), the
//! original bytes asserted at that site (`expect`), and
//! the bytes an enable writes (`write`). There is no
//! allocation, no symbol registration, no code cave — the
//! estate's mechanism is the symmetric byte patch and its
//! byte-exact revert, nothing else.
//!
//! Safety shape (design §2/§5): a script parses and
//! validates completely before any target is touched;
//! every refusal is named; `expect`/`write` are equal
//! length by construction, so an enable can never shift
//! the target's layout; the revert bytes are never taken
//! from the script at disable time but from the patch
//! record the enable wrote into the session table
//! ([`PatchRecord`]), so disable is byte-exact by
//! construction.
//!
//! Identity: a script's id is content-derived over the
//! canonical serialisation of its parsed form, so two
//! spellings of the same script (key order, hex case,
//! spacing) share one id — the property the session
//! table's patch records key on.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{ErrorCode, FathomError};
use crate::evidence::sha256_hex;
use crate::limits::{PATCH_BYTES_MAX, PATCH_SCRIPT_BYTES_MAX, PATCH_SITES_MAX};
use crate::session_table::PointerChain;

/// On-disk / on-the-wire format tag of a patch script.
pub const PATCH_SCRIPT_FORMAT: &str = "fathom-patch-script/1";

/// Format tag of one patch record in a session table's
/// `patch_records` section (the section is opaque in v1;
/// lane L6 owns this shape).
pub const PATCH_RECORD_FORMAT: &str = "fathom-patch-record/1";

/// Prefix of every patch-script id.
pub const PATCH_SCRIPT_ID_PREFIX: &str = "patch-";

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

/// Lowercase contiguous hex of `bytes` — the byte-string
/// spelling every fathom artefact uses.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Parse a hex byte string: space-separated byte tokens
/// or one contiguous even-length string; case-insensitive.
/// Wildcards are refused — this parser serves byte strings
/// that must be exact (expect/write), never patterns.
pub fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, FathomError> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(invalid("a hex byte string is empty"));
    }
    if !compact.len().is_multiple_of(2) {
        return Err(invalid(format!(
            "hex byte string '{text}' has an odd number of digits"
        )));
    }
    let mut out = Vec::with_capacity(compact.len() / 2);
    for pair in compact.as_bytes().chunks(2) {
        let pair = std::str::from_utf8(pair).expect("ascii hex");
        let byte = u8::from_str_radix(pair, 16)
            .map_err(|_| invalid(format!("hex byte string '{text}' is not hex")))?;
        out.push(byte);
    }
    Ok(out)
}

/// Serde for byte strings carried as hex text.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::bytes_to_hex(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        super::parse_hex_bytes(&text).map_err(serde::de::Error::custom)
    }
}

/// Syntactic check of an AOB pattern string, mirroring
/// the grammar the scan family's parser accepts (space-
/// separated 1–2 char tokens of hex digits / `?`, or one
/// contiguous even-length string of the same alphabet).
/// The observe layer re-parses with the real pattern type
/// at resolution; this check exists so a malformed script
/// refuses at parse time, before any target is touched.
fn validate_aob_pattern_syntax(text: &str) -> Result<(), FathomError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(invalid("an AOB site needs a non-empty pattern"));
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() > 1 {
        for token in tokens {
            if token.is_empty()
                || token.len() > 2
                || !token.bytes().all(|b| b.is_ascii_hexdigit() || b == b'?')
            {
                return Err(invalid(format!(
                    "AOB pattern '{text}' is invalid: token '{token}' is not 1-2 hex/? chars"
                )));
            }
        }
        return Ok(());
    }
    let only = tokens[0];
    if !only.len().is_multiple_of(2) || !only.bytes().all(|b| b.is_ascii_hexdigit() || b == b'?') {
        return Err(invalid(format!(
            "AOB pattern '{text}' is invalid: a contiguous pattern is even-length hex/? chars"
        )));
    }
    Ok(())
}

/// Where one patch lands. Resolution is the observe
/// layer's work; the shapes are the three the design's
/// machinery (L1 AOB, L2 chains, live maps) resolves.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PatchSite {
    /// A wildcard byte pattern that must resolve to
    /// exactly one hit in the live target (optionally
    /// confined to one module), plus a signed adjustment.
    Aob {
        pattern: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module: Option<String>,
        #[serde(default, skip_serializing_if = "is_zero_i64")]
        offset: i64,
    },
    /// A module's load base plus an offset; the result
    /// must land inside that module's mappings.
    ModuleOffset { module: String, offset: u64 },
    /// An L2 pointer chain, resolved live.
    PointerChain { chain: PointerChain },
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

impl PatchSite {
    /// Validate the site's shape (the checks that need no
    /// live target).
    pub fn validate(&self) -> Result<(), FathomError> {
        match self {
            PatchSite::Aob {
                pattern, module, ..
            } => {
                validate_aob_pattern_syntax(pattern)?;
                if let Some(module) = module
                    && module.trim().is_empty()
                {
                    return Err(invalid("an AOB site's module name is empty"));
                }
                Ok(())
            }
            PatchSite::ModuleOffset { module, .. } => {
                if module.trim().is_empty() {
                    return Err(invalid("a module_offset site needs a module name"));
                }
                Ok(())
            }
            PatchSite::PointerChain { chain } => chain.validate(),
        }
    }
}

/// One named byte patch: a site, the original bytes
/// asserted there, and the bytes an enable writes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PatchEntry {
    /// Patch name; unique within the script — a name is
    /// an identity the patch records key on.
    pub name: String,
    /// Where the patch lands.
    pub site: PatchSite,
    /// The original bytes the site must currently hold
    /// for an enable to proceed (hex text).
    #[serde(with = "hex_bytes")]
    pub expect: Vec<u8>,
    /// The bytes an enable writes (hex text); exactly
    /// `expect`'s length, so a patch never shifts layout.
    #[serde(with = "hex_bytes")]
    pub write: Vec<u8>,
}

impl PatchEntry {
    /// Validate the entry's shape.
    pub fn validate(&self) -> Result<(), FathomError> {
        if self.name.trim().is_empty() {
            return Err(invalid("a patch needs a non-empty name"));
        }
        if self.expect.is_empty() {
            return Err(invalid(format!(
                "patch '{}' asserts no original bytes; an unasserted patch is refused",
                self.name
            )));
        }
        if self.expect.len() > PATCH_BYTES_MAX {
            return Err(invalid(format!(
                "patch '{}' carries {} bytes, over the {PATCH_BYTES_MAX} cap",
                self.name,
                self.expect.len()
            )));
        }
        if self.write.len() != self.expect.len() {
            return Err(invalid(format!(
                "patch '{}' writes {} bytes over {} asserted bytes; a patch never shifts layout — refused",
                self.name,
                self.write.len(),
                self.expect.len()
            )));
        }
        self.site.validate()
    }
}

/// One patch script: the unit `patch_check` verifies and
/// `patch_apply` executes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PatchScript {
    /// Format tag ([`PATCH_SCRIPT_FORMAT`]).
    pub format: String,
    /// Script name (operator-facing; part of identity).
    pub name: String,
    /// The patches, in authoring order.
    pub patches: Vec<PatchEntry>,
}

impl PatchScript {
    /// Parse a script from its JSON text form (the form
    /// the tools accept). Size-capped, then fully
    /// validated: a script that parses is a script whose
    /// every refusal-by-shape has already fired.
    pub fn parse(text: &str) -> Result<PatchScript, FathomError> {
        if text.len() > PATCH_SCRIPT_BYTES_MAX {
            return Err(invalid(format!(
                "a patch script is {} bytes, over the {PATCH_SCRIPT_BYTES_MAX} cap",
                text.len()
            )));
        }
        let script: PatchScript = serde_json::from_str(text).map_err(|e| {
            invalid(format!(
                "the patch script is malformed ({e}); the shape is \
                 {{\"format\": \"{PATCH_SCRIPT_FORMAT}\", \"name\": ..., \
                 \"patches\": [{{\"name\": ..., \"site\": {{\"kind\": \"aob\", \"pattern\": ...}}, \
                 \"expect\": \"hex\", \"write\": \"hex\"}}]}}"
            ))
        })?;
        script.validate()?;
        Ok(script)
    }

    /// Parse a script from a JSON value (the object form
    /// of the tools' `script` argument).
    pub fn parse_value(value: &Value) -> Result<PatchScript, FathomError> {
        let script: PatchScript = serde_json::from_value(value.clone()).map_err(|e| {
            invalid(format!(
                "the patch script is malformed ({e}); see patch_check for the shape"
            ))
        })?;
        script.validate()?;
        Ok(script)
    }

    /// Validate the whole script's shape.
    pub fn validate(&self) -> Result<(), FathomError> {
        if self.format != PATCH_SCRIPT_FORMAT {
            return Err(invalid(format!(
                "a patch script carries format '{PATCH_SCRIPT_FORMAT}', not '{}'",
                self.format
            )));
        }
        if self.name.trim().is_empty() {
            return Err(invalid("a patch script needs a non-empty name"));
        }
        if self.patches.is_empty() || self.patches.len() > PATCH_SITES_MAX {
            return Err(invalid(format!(
                "a patch script carries 1..={PATCH_SITES_MAX} patches, not {}",
                self.patches.len()
            )));
        }
        let mut names: Vec<&str> = Vec::with_capacity(self.patches.len());
        for patch in &self.patches {
            patch.validate()?;
            if names.contains(&patch.name.as_str()) {
                return Err(invalid(format!(
                    "patch name '{}' appears twice; a patch name is an identity — refused",
                    patch.name
                )));
            }
            names.push(patch.name.as_str());
        }
        Ok(())
    }

    /// Canonical bytes of the parsed script (the bytes
    /// the script id is taken over).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let body = serde_json::to_string(self).expect("patch script serializes");
        format!("{body}\n").into_bytes()
    }

    /// Content-derived script id (`patch-<16 hex>`).
    pub fn script_id(&self) -> String {
        let digest = sha256_hex(&self.canonical_bytes());
        format!("{PATCH_SCRIPT_ID_PREFIX}{}", &digest[..16])
    }
}

/// One site transition inside a [`PatchRecord`]: the
/// bytes before and after the recorded action.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PatchSiteRecord {
    /// The patch's name in its script.
    pub patch: String,
    /// The resolved address the action touched.
    pub address: u64,
    /// Bytes at the address before the action (hex).
    pub original_bytes: String,
    /// Bytes at the address after the action (hex).
    pub written_bytes: String,
}

/// One patch record: the session-table entry an enable
/// or a disable appends (design §2: every apply records
/// address + original + written bytes, so disable is
/// byte-exact by construction). `seq` is the record's
/// 1-based position among the table's patch records at
/// append time — the table sorts opaque entries by
/// canonical identity, so ordering cannot carry meaning;
/// the sequence is what a disable names in `reverts_seq`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PatchRecord {
    /// Format tag ([`PATCH_RECORD_FORMAT`]).
    pub format: String,
    /// 1-based sequence among the table's patch records.
    pub seq: u64,
    /// The script's content-derived id.
    pub script_id: String,
    /// The script's name.
    pub script_name: String,
    /// The seat-session handle the action ran under.
    pub seat_session: String,
    /// The named-gap authorisation the seat session was
    /// issued for (design §5: the authorisation is
    /// recorded in the session table).
    pub authorisation: String,
    /// SHA-256 of the target binary the action ran
    /// against.
    pub target_exe_sha256: String,
    /// `enable` or `disable`.
    pub action: String,
    /// For a disable: the `seq` of the enable record it
    /// reverts. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverts_seq: Option<u64>,
    /// The site transitions, in script order.
    pub sites: Vec<PatchSiteRecord>,
}

impl PatchRecord {
    /// The record as the opaque JSON value the session
    /// table carries.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("patch record serializes")
    }

    /// Read a record back from a session-table entry;
    /// `None` for entries that are not patch records
    /// (foreign shapes in the section are not ours to
    /// interpret).
    pub fn from_value(value: &Value) -> Option<PatchRecord> {
        if value.get("format").and_then(Value::as_str) != Some(PATCH_RECORD_FORMAT) {
            return None;
        }
        serde_json::from_value(value.clone()).ok()
    }
}

/// The patch records a session table carries, read back
/// typed, in section order.
pub fn patch_records_of(table: &crate::session_table::SessionTable) -> Vec<PatchRecord> {
    table
        .patch_records
        .iter()
        .filter_map(PatchRecord::from_value)
        .collect()
}

/// The open enable for `script_id`: the enable record no
/// disable record reverts. `None` when the script is not
/// currently applied (never enabled, or already
/// disabled).
pub fn find_open_enable<'a>(
    records: &'a [PatchRecord],
    script_id: &str,
) -> Option<&'a PatchRecord> {
    let reverted: Vec<u64> = records
        .iter()
        .filter(|r| r.action == "disable")
        .filter_map(|r| r.reverts_seq)
        .collect();
    records
        .iter()
        .filter(|r| r.action == "enable" && r.script_id == script_id)
        .filter(|r| !reverted.contains(&r.seq))
        .max_by_key(|r| r.seq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SCRIPT: &str = r#"{
        "format": "fathom-patch-script/1",
        "name": "fixture-freeze",
        "patches": [
            {"name": "counter-hold",
             "site": {"kind": "aob", "pattern": "DE AD ?? EF", "module": "fixture"},
             "expect": "DE AD BE EF", "write": "90 90 90 90"},
            {"name": "direct",
             "site": {"kind": "module_offset", "module": "fixture", "offset": 4660},
             "expect": "0102", "write": "0304"}
        ]
    }"#;

    #[test]
    fn validation_parse_and_identity() {
        let script = PatchScript::parse(SCRIPT).unwrap();
        assert_eq!(script.patches.len(), 2);
        assert_eq!(script.patches[0].expect, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(script.patches[0].write, vec![0x90; 4]);
        assert!(script.script_id().starts_with("patch-"));
        // Identity is over the parsed form: reordered keys,
        // different hex spelling, same script.
        let respelled = PatchScript::parse_value(&json!({
            "patches": [
                {"write": "90909090", "expect": "deadbeef", "name": "counter-hold",
                 "site": {"module": "fixture", "pattern": "DE AD ?? EF", "kind": "aob"}},
                {"write": "0304", "expect": "0102", "name": "direct",
                 "site": {"offset": 4660, "module": "fixture", "kind": "module_offset"}}
            ],
            "name": "fixture-freeze",
            "format": "fathom-patch-script/1"
        }))
        .unwrap();
        assert_eq!(script.script_id(), respelled.script_id());
        assert_eq!(script.canonical_bytes(), respelled.canonical_bytes());
    }

    #[test]
    fn validation_chain_site_round_trips() {
        let script = PatchScript::parse_value(&json!({
            "format": "fathom-patch-script/1",
            "name": "chained",
            "patches": [{"name": "via-chain",
                "site": {"kind": "pointer_chain",
                         "chain": {"module": "game", "base_offset": 32, "offsets": [8, 0]}},
                "expect": "aa", "write": "bb"}]
        }))
        .unwrap();
        assert_eq!(script.patches.len(), 1);
        assert_eq!(script.script_id(), script.script_id());
    }

    #[test]
    fn adversarial_refusals() {
        // Wrong format tag.
        assert!(PatchScript::parse(
            r#"{"format":"other/1","name":"x","patches":[{"name":"p","site":{"kind":"module_offset","module":"m","offset":0},"expect":"aa","write":"bb"}]}"#
        )
        .is_err());
        // No patches.
        assert!(
            PatchScript::parse(r#"{"format":"fathom-patch-script/1","name":"x","patches":[]}"#)
                .is_err()
        );
        // Duplicate patch names.
        assert!(PatchScript::parse(
            r#"{"format":"fathom-patch-script/1","name":"x","patches":[
                {"name":"p","site":{"kind":"module_offset","module":"m","offset":0},"expect":"aa","write":"bb"},
                {"name":"p","site":{"kind":"module_offset","module":"m","offset":4},"expect":"aa","write":"bb"}]}"#
        )
        .is_err());
        // Length mismatch (a patch never shifts layout).
        assert!(PatchScript::parse(
            r#"{"format":"fathom-patch-script/1","name":"x","patches":[{"name":"p","site":{"kind":"module_offset","module":"m","offset":0},"expect":"aabb","write":"cc"}]}"#
        )
        .is_err());
        // Empty expect (unasserted patch).
        assert!(PatchScript::parse(
            r#"{"format":"fathom-patch-script/1","name":"x","patches":[{"name":"p","site":{"kind":"module_offset","module":"m","offset":0},"expect":"","write":""}]}"#
        )
        .is_err());
        // Wildcard in write bytes (exactness parser).
        assert!(PatchScript::parse(
            r#"{"format":"fathom-patch-script/1","name":"x","patches":[{"name":"p","site":{"kind":"module_offset","module":"m","offset":0},"expect":"aa","write":"??"}]}"#
        )
        .is_err());
        // Bad AOB syntax.
        assert!(PatchScript::parse(
            r#"{"format":"fathom-patch-script/1","name":"x","patches":[{"name":"p","site":{"kind":"aob","pattern":"ZZ ZZ"},"expect":"aa","write":"bb"}]}"#
        )
        .is_err());
        // A chain with no offsets fails the chain's own
        // validation.
        assert!(PatchScript::parse(
            r#"{"format":"fathom-patch-script/1","name":"x","patches":[{"name":"p","site":{"kind":"pointer_chain","chain":{"module":"m","base_offset":0,"offsets":[]}},"expect":"aa","write":"bb"}]}"#
        )
        .is_err());
        // Unknown site kind.
        assert!(PatchScript::parse(
            r#"{"format":"fathom-patch-script/1","name":"x","patches":[{"name":"p","site":{"kind":"teleport"},"expect":"aa","write":"bb"}]}"#
        )
        .is_err());
    }

    fn record(seq: u64, action: &str, reverts_seq: Option<u64>) -> PatchRecord {
        PatchRecord {
            format: PATCH_RECORD_FORMAT.to_string(),
            seq,
            script_id: "patch-0123456789abcdef".to_string(),
            script_name: "s".to_string(),
            seat_session: "seat-0123456789abcdef".to_string(),
            authorisation: "gap".to_string(),
            target_exe_sha256: "0".repeat(64),
            action: action.to_string(),
            reverts_seq,
            sites: vec![PatchSiteRecord {
                patch: "p".to_string(),
                address: 4096,
                original_bytes: "aa".to_string(),
                written_bytes: "bb".to_string(),
            }],
        }
    }

    #[test]
    fn validation_record_round_trip_and_open_enable() {
        let enable = record(1, "enable", None);
        let value = enable.to_value();
        assert_eq!(PatchRecord::from_value(&value), Some(enable.clone()));
        // Foreign entries are not ours.
        assert_eq!(PatchRecord::from_value(&json!({"format": "other/1"})), None);
        assert_eq!(PatchRecord::from_value(&json!({"x": 1})), None);
        // Open while no disable reverts it.
        assert_eq!(
            find_open_enable(&[enable.clone()], "patch-0123456789abcdef"),
            Some(&enable)
        );
        // Closed once a disable reverts its seq.
        let disable = record(2, "disable", Some(1));
        let records = vec![enable.clone(), disable];
        assert_eq!(
            find_open_enable(&records, "patch-0123456789abcdef"),
            None
        );
        // A different script's enable is independent.
        assert_eq!(find_open_enable(&[enable], "patch-ffffffffffffffff"), None);
    }
}
