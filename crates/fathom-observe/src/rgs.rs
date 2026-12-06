//! `inspect_rgs_scene` (C5b — Fyrox `.rgs` scene census rung;
//! design: `RGS-RUNG-DESIGN.md` in the wing's workspace).
//!
//! A bounded recursive-descent parser for the Fyrox Visitor
//! TEXT form (FTAX grammar), ported from the design lane's
//! prototype (`census_rgs.py`, sha256 `a6afb870…`): the
//! template ships the text form under the `.rgs` extension,
//! and which form a file is in is established from its header
//! bytes, never from the extension. Static only — parsing is
//! never execution.
//!
//! Fail-closed: a malformed text-form file is a typed refusal
//! and no partial census is emitted. The binary Visitor form
//! has no in-estate specimen and is NOT specified by the
//! design: a non-FTAX file is reported as cannot-establish,
//! never guessed at.

use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// File bytes accepted (the design's bound).
const FILE_BYTES_MAX: usize = 67_108_864;
/// Nodes accepted in one scene.
const NODES_MAX: usize = 1_000_000;
/// Nesting depth accepted.
const DEPTH_MAX: usize = 512;
/// TypeUuid entries listed in the inventory finding.
const UUIDS_LISTED_MAX: usize = 64;

fn refusal(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message.into())
}

/// One parsed field: (name, type, value).
type Field = (String, String, String);

#[derive(Debug)]
struct Node {
    name: String,
    fields: Vec<Field>,
    children: Vec<Node>,
}

/// The census product over one parsed scene.
#[derive(Debug, Serialize)]
struct RgsCensus {
    field_types: BTreeMap<String, usize>,
    max_depth: usize,
    node_count: usize,
    node_names: BTreeMap<String, usize>,
    pool: Option<PoolCheck>,
    type_uuids: Vec<TypeUuidEntry>,
}

#[derive(Debug, Serialize)]
struct PoolCheck {
    declared_records: u64,
    parsed_records: usize,
}

#[derive(Debug, Serialize)]
struct TypeUuidEntry {
    carrier_node: String,
    parent_node: Option<String>,
    uuid: String,
}

/// Which form a file is in, from its header bytes alone.
#[derive(Debug, PartialEq)]
enum RgsForm {
    /// Starts with the FTAX header prefix: the text grammar
    /// applies, and a malformed file is a refusal.
    Text,
    /// Anything else: the binary Visitor form (or a foreign
    /// file) — cannot-establish for this rung.
    Other,
}

fn classify(data: &[u8]) -> RgsForm {
    if data.starts_with(b"FTAX:") {
        RgsForm::Text
    } else {
        RgsForm::Other
    }
}

/// Inspect one `.rgs` scene file.
pub(crate) fn inspect_rgs_scene(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !target.is_file() {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "RGS target must be a regular file",
        ));
    }
    let data = read_bounded(&target)?;
    let mut evidence = Evidence::new("inspect_rgs_scene", "fyrox");
    evidence.add_finding(Finding::new(
        "rgs_archive",
        Confidence::Observed,
        json!({
            "sha256": sha256_hex(&data),
            "size_bytes": data.len(),
        }),
    ));
    match classify(&data) {
        RgsForm::Other => {
            evidence.add_unknown(
                "rgs_form",
                "file does not carry the FTAX text-form header; the binary Visitor form is cannot-establish for this rung (no binary specimen exists in-estate) and is not guessed at",
            );
            evidence.coverage.examined = 1;
            evidence.coverage.total = 1;
            evidence.coverage.exhaustive = false;
        }
        RgsForm::Text => {
            let (version, census) = census(&data)?;
            evidence.add_finding(Finding::new(
                "rgs_census",
                Confidence::Observed,
                json!({
                    "field_types": census.field_types,
                    "form": "visitor_text_ftax",
                    "max_depth": census.max_depth,
                    "node_count": census.node_count,
                    "node_names": census.node_names,
                    "version": version,
                }),
            ));
            match &census.pool {
                Some(pool) => evidence.add_finding(Finding::new(
                    "rgs_scene_graph_pool",
                    Confidence::Observed,
                    serde_json::to_value(pool).unwrap_or(Value::Null),
                )),
                None => evidence.add_unknown(
                    "rgs_scene_graph_pool",
                    "no Scene>Graph>Pool>Records node in this scene; the pool cross-check is not applicable",
                ),
            }
            evidence.add_finding(Finding::new(
                "rgs_type_uuid_inventory",
                Confidence::Observed,
                json!({
                    "count": census.type_uuids.len(),
                    "entries": census
                        .type_uuids
                        .iter()
                        .take(UUIDS_LISTED_MAX)
                        .collect::<Vec<_>>(),
                    "truncated": census.type_uuids.len() > UUIDS_LISTED_MAX,
                }),
            ));
            evidence.coverage.examined = census.node_count as u64;
            evidence.coverage.total = census.node_count as u64;
            evidence.coverage.exhaustive = true;
        }
    }
    Ok(evidence.to_value())
}

fn read_bounded(target: &Path) -> Result<Vec<u8>, FathomError> {
    let mut file = std::fs::File::open(target).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot open RGS scene: {e}"),
        )
    })?;
    let mut data = Vec::new();
    file.read_to_end(&mut data).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read RGS scene: {e}"),
        )
    })?;
    if data.len() > FILE_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!("RGS scene exceeds the bound of {FILE_BYTES_MAX} bytes"),
        ));
    }
    Ok(data)
}

/// Parse the field list starting just past `[`; returns the
/// fields and the position just past `]`.
fn parse_fields(text: &str, mut pos: usize) -> Result<(Vec<Field>, usize), FathomError> {
    let bytes = text.as_bytes();
    let mut fields = Vec::new();
    loop {
        if pos >= bytes.len() {
            return Err(refusal("unexpected end of line inside field list"));
        }
        if bytes[pos] == b']' {
            return Ok((fields, pos + 1));
        }
        let name_start = pos;
        while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
            pos += 1;
        }
        if pos == name_start {
            return Err(refusal(format!("bad field name at column {pos}")));
        }
        let name = &text[name_start..pos];
        if pos >= bytes.len() || bytes[pos] != b'<' {
            return Err(refusal(format!("field {name}: expected '<'")));
        }
        let colon = text[pos..]
            .find(':')
            .map(|at| pos + at)
            .ok_or_else(|| refusal(format!("field {name}: expected ':'")))?;
        let ftype = &text[pos + 1..colon];
        if ftype.is_empty()
            || !ftype
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(refusal(format!("field {name}: bad type {ftype:?}")));
        }
        let end = text[colon..]
            .find('>')
            .map(|at| colon + at)
            .ok_or_else(|| refusal(format!("field {name}: unterminated value")))?;
        let value = &text[colon + 1..end];
        if value.contains('<') || value.contains('\t') {
            return Err(refusal(format!("field {name}: value contains '<' or tab")));
        }
        fields.push((name.to_string(), ftype.to_string(), value.to_string()));
        pos = end + 1;
    }
}

struct Parser<'a> {
    lines: &'a [&'a str],
    pos: usize,
    node_count: usize,
}

impl Parser<'_> {
    fn parse_node(&mut self, depth: usize) -> Result<Node, FathomError> {
        if depth > DEPTH_MAX {
            return Err(refusal(format!(
                "nesting exceeds the depth bound of {DEPTH_MAX}"
            )));
        }
        let line = self
            .lines
            .get(self.pos)
            .ok_or_else(|| refusal("unexpected end of file inside node tree (truncated?)"))?;
        let indent = line.len() - line.trim_start_matches('\t').len();
        if indent != depth {
            return Err(refusal(format!(
                "line {}: indentation {indent} != depth {depth}",
                self.pos + 2
            )));
        }
        let body = &line[indent..];
        let name_end = body
            .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
            .unwrap_or(body.len());
        if name_end == 0 {
            return Err(refusal(format!("line {}: bad node name", self.pos + 2)));
        }
        let name = &body[..name_end];
        if body.as_bytes().get(name_end) != Some(&b'[') {
            return Err(refusal(format!(
                "line {}: node {name}: expected '['",
                self.pos + 2
            )));
        }
        let (fields, after) = parse_fields(body, name_end + 1)?;
        let rest = &body[after..];
        self.pos += 1;
        self.node_count += 1;
        if self.node_count > NODES_MAX {
            return Err(FathomError::new(
                ErrorCode::ResourceConstraint,
                format!("node count exceeds the bound of {NODES_MAX}"),
            ));
        }
        if rest == "{}" {
            return Ok(Node {
                name: name.to_string(),
                fields,
                children: Vec::new(),
            });
        }
        if !rest.is_empty() {
            return Err(refusal(format!(
                "line {}: node {name}: expected '{{}}' or end of line",
                self.pos + 1
            )));
        }
        let open = "\t".repeat(depth) + "{";
        if self.lines.get(self.pos) != Some(&open.as_str()) {
            return Err(refusal(format!(
                "line {}: node {name}: expected its '{{' on the next line",
                self.pos + 2
            )));
        }
        self.pos += 1;
        let mut children = Vec::new();
        loop {
            let closing = "\t".repeat(depth) + "}";
            match self.lines.get(self.pos) {
                None => {
                    return Err(refusal(format!(
                        "unexpected end of file: node {name} is never closed (truncated?)"
                    )));
                }
                Some(line) if *line == closing => {
                    self.pos += 1;
                    return Ok(Node {
                        name: name.to_string(),
                        fields,
                        children,
                    });
                }
                _ => children.push(self.parse_node(depth + 1)?),
            }
        }
    }
}

/// Parse and census one text-form scene. Returns the FTAX
/// version and the census; any structural inconsistency is a
/// typed refusal and no census is produced.
fn census(data: &[u8]) -> Result<(u32, RgsCensus), FathomError> {
    if data.is_empty() {
        return Err(refusal("empty file"));
    }
    let text = std::str::from_utf8(data)
        .ok()
        .filter(|text| text.is_ascii())
        .ok_or_else(|| refusal("file is not ASCII (not the FTAX text form)"))?;
    if !text.ends_with("\r\n") {
        return Err(refusal("file does not end with CRLF (truncated?)"));
    }
    let lines: Vec<&str> = text[..text.len() - 2].split("\r\n").collect();
    if lines
        .iter()
        .any(|line| line.contains('\n') || line.contains('\r'))
    {
        return Err(refusal("file has non-CRLF line endings"));
    }
    let header = lines[0];
    let version = parse_header(header)
        .ok_or_else(|| refusal("missing FTAX header (not a Visitor text-form scene)"))?;
    let mut parser = Parser {
        lines: &lines[1..],
        pos: 0,
        node_count: 0,
    };
    let root = parser.parse_node(0)?;
    if parser.pos != lines.len() - 1 {
        return Err(refusal("trailing content after the root node"));
    }
    let mut census = RgsCensus {
        field_types: BTreeMap::new(),
        max_depth: 0,
        node_count: parser.node_count,
        node_names: BTreeMap::new(),
        pool: None,
        type_uuids: Vec::new(),
    };
    walk(&root, 0, &[], &mut census)?;
    Ok((version, census))
}

/// `FTAX:<digits>;` exactly.
fn parse_header(line: &str) -> Option<u32> {
    let digits = line.strip_prefix("FTAX:")?.strip_suffix(';')?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn walk(
    node: &Node,
    depth: usize,
    trail: &[String],
    census: &mut RgsCensus,
) -> Result<(), FathomError> {
    census.max_depth = census.max_depth.max(depth);
    *census.node_names.entry(node.name.clone()).or_insert(0) += 1;
    for (field_name, field_type, value) in &node.fields {
        *census.field_types.entry(field_type.clone()).or_insert(0) += 1;
        if field_name == "TypeUuid" && field_type == "uuid" {
            census.type_uuids.push(TypeUuidEntry {
                carrier_node: node.name.clone(),
                parent_node: trail.last().cloned(),
                uuid: value.clone(),
            });
        }
    }
    let at_pool_records = trail.len() == 4
        && trail[0] == "__ROOT__"
        && trail[1] == "Scene"
        && trail[2] == "Graph"
        && trail[3] == "Pool";
    if at_pool_records && node.name == "Records" {
        let declared = node.fields.iter().find_map(|(name, ftype, value)| {
            if name == "Length" && ftype == "u32" {
                value.parse::<u64>().ok()
            } else {
                None
            }
        });
        let parsed = node
            .children
            .iter()
            .filter(|child| child.name.starts_with("Item"))
            .count();
        match declared {
            Some(declared) if declared == parsed as u64 => {
                census.pool = Some(PoolCheck {
                    declared_records: declared,
                    parsed_records: parsed,
                });
            }
            other => {
                return Err(refusal(format!(
                    "pool cross-check failed: declared {other:?}, parsed {parsed}"
                )));
            }
        }
    }
    let mut child_trail = trail.to_vec();
    child_trail.push(node.name.clone());
    for child in &node.children {
        walk(child, depth + 1, &child_trail, census)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a small FTAX scene: root → Scene → Graph → Pool →
    /// Records (Length 2, two Item children) plus one node
    /// carrying a TypeUuid field.
    fn fixture_scene() -> Vec<u8> {
        let lines = [
            "FTAX:0;",
            "__ROOT__[]",
            "{",
            "\tScene[]",
            "\t{",
            "\t\tGraph[]",
            "\t\t{",
            "\t\t\tPool[]",
            "\t\t\t{",
            "\t\t\t\tRecords[Length<u32:2>]",
            "\t\t\t\t{",
            "\t\t\t\t\tItem0[]{}",
            "\t\t\t\t\tItem1[TypeUuid<uuid:11111111-2222-3333-4444-555555555555>]{}",
            "\t\t\t\t}",
            "\t\t\t}",
            "\t\t}",
            "\t}",
            "}",
        ];
        let mut data = Vec::new();
        for line in lines {
            data.extend_from_slice(line.as_bytes());
            data.extend_from_slice(b"\r\n");
        }
        data
    }

    #[test]
    fn validation_fixture_census_agrees() {
        let (version, census) = census(&fixture_scene()).unwrap();
        assert_eq!(version, 0);
        assert_eq!(census.node_count, 7);
        assert_eq!(census.max_depth, 5);
        assert_eq!(census.node_names["Records"], 1);
        assert_eq!(census.field_types["u32"], 1);
        assert_eq!(census.field_types["uuid"], 1);
        let pool = census.pool.expect("pool cross-check must be recorded");
        assert_eq!(pool.declared_records, 2);
        assert_eq!(pool.parsed_records, 2);
        assert_eq!(census.type_uuids.len(), 1);
        assert_eq!(census.type_uuids[0].carrier_node, "Item1");
        assert_eq!(census.type_uuids[0].parent_node.as_deref(), Some("Records"));
    }

    #[test]
    fn adversarial_pool_mismatch_is_a_refusal() {
        // Positive control for the cross-check: a declared
        // Length that disagrees with the parsed Item records
        // must refuse, never report.
        let mut data = fixture_scene();
        let text = String::from_utf8(data.clone()).unwrap();
        let corrupted = text.replace("Length<u32:2>", "Length<u32:3>");
        data.copy_from_slice(corrupted.as_bytes());
        assert!(census(&data).is_err());
    }

    #[test]
    fn adversarial_truncated_scene_is_a_refusal() {
        let data = fixture_scene();
        assert!(census(&data[..data.len() - 10]).is_err());
        let text = String::from_utf8(data.clone()).unwrap();
        let half: String = text.lines().take(6).collect::<Vec<_>>().join("\r\n") + "\r\n";
        assert!(census(half.as_bytes()).is_err());
    }

    #[test]
    fn adversarial_bad_header_is_a_refusal_and_binary_is_other() {
        let mut data = fixture_scene();
        data[0] = b'X';
        // No longer FTAX at all: the classifier routes it to
        // cannot-establish, and the text census refuses.
        assert_eq!(classify(&data), RgsForm::Other);
        assert!(census(&data).is_err());
        assert_eq!(classify(b"\x7fELF binary scene"), RgsForm::Other);
        assert_eq!(classify(&fixture_scene()), RgsForm::Text);
    }

    #[test]
    fn adversarial_trailing_content_is_a_refusal() {
        let mut data = fixture_scene();
        data.extend_from_slice(b"Extra[]{}\r\n");
        assert!(census(&data).is_err());
    }
}
