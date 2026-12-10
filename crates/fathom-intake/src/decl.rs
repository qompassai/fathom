//! Stage 0 — the corpus declaration.
//!
//! A run exists only inside an operator-authored declaration: the
//! enumerated item manifest (path + sha256 per item), provenance,
//! the named consumer destination, and the check set. No
//! declaration, no run (design stage 0).
//!
//! Format `corpus-declaration/1` — a line format, tab-separated
//! fields, backslash escaping in values:
//!
//! ```text
//! corpus-declaration/1
//! declared-by: <operator identity>
//! created: <timestamp text>
//! consumer: <named consumer destination>
//! item\tsha256=<64 hex>\tbytes=<n>\torigin=<class>\torigin-name=<text>\tpath=<path>
//! ```
//!
//! Census integrity (intake skill): counts in a declaration are
//! gate figures, so `declare` produces them only after two
//! mechanically independent enumerations of the root agree — on
//! count, on total bytes, and on the (path, bytes) multiset.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::sha256::Sha256;

pub const FORMAT_HEADER: &str = "corpus-declaration/1";

/// Origin classes of record (design stage 1).
pub const ORIGIN_CLASSES: &[&str] = &[
    "owner",
    "estate-generated",
    "estate-machine",
    "external",
    "corpus",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclItem {
    pub sha256_hex: String,
    pub bytes: u64,
    pub origin_class: String,
    pub origin_name: String,
    /// Path as written in the declaration. Relative paths resolve
    /// against the declaration's base directory at screen time.
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct Declaration {
    pub declared_by: String,
    pub created: String,
    pub consumer: String,
    pub items: Vec<DeclItem>,
    /// sha256 of the declaration file's exact bytes — the run's
    /// scope identity, cited in every run record.
    pub file_sha256_hex: String,
}

#[derive(Debug)]
pub struct DeclError(pub String);

impl std::fmt::Display for DeclError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for DeclError {}

fn escape_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_value(value: &str) -> Result<String, DeclError> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                other => {
                    return Err(DeclError(format!(
                        "invalid escape in declaration value: \\{}",
                        other.map(|c| c.to_string()).unwrap_or_default()
                    )));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

impl Declaration {
    /// Serialise (without the file hash, which is computed over the
    /// written bytes by the caller).
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(FORMAT_HEADER);
        out.push('\n');
        out.push_str(&format!(
            "declared-by: {}\n",
            escape_value(&self.declared_by)
        ));
        out.push_str(&format!("created: {}\n", escape_value(&self.created)));
        out.push_str(&format!("consumer: {}\n", escape_value(&self.consumer)));
        for item in &self.items {
            out.push_str(&format!(
                "item\tsha256={}\tbytes={}\torigin={}\torigin-name={}\tpath={}\n",
                item.sha256_hex,
                item.bytes,
                escape_value(&item.origin_class),
                escape_value(&item.origin_name),
                escape_value(&item.path),
            ));
        }
        out
    }

    /// Parse a declaration from its exact bytes. Strict: unknown or
    /// malformed lines are errors — a gate figure never drifts
    /// silently.
    pub fn parse(bytes: &[u8]) -> Result<Declaration, DeclError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| DeclError("declaration is not valid UTF-8".to_string()))?;
        let mut lines = text.lines();
        let header = lines.next().unwrap_or("");
        if header != FORMAT_HEADER {
            return Err(DeclError(format!(
                "declaration header mismatch: expected {FORMAT_HEADER}, found {header:?}"
            )));
        }
        let mut declared_by = None;
        let mut created = None;
        let mut consumer = None;
        let mut items = Vec::new();
        for (index, line) in lines.enumerate() {
            let lineno = index + 2;
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("item\t") {
                let mut sha256_hex = None;
                let mut item_bytes = None;
                let mut origin = None;
                let mut origin_name = None;
                let mut path = None;
                for field in rest.split('\t') {
                    let (key, value) = field
                        .split_once('=')
                        .ok_or_else(|| DeclError(format!("line {lineno}: field without '='")))?;
                    match key {
                        "sha256" => sha256_hex = Some(value.to_string()),
                        "bytes" => {
                            item_bytes = Some(value.parse::<u64>().map_err(|_| {
                                DeclError(format!("line {lineno}: bytes is not a number"))
                            })?);
                        }
                        "origin" => origin = Some(unescape_value(value)?),
                        "origin-name" => origin_name = Some(unescape_value(value)?),
                        "path" => path = Some(unescape_value(value)?),
                        other => {
                            return Err(DeclError(format!(
                                "line {lineno}: unknown item field {other:?}"
                            )));
                        }
                    }
                }
                let sha256_hex = sha256_hex
                    .ok_or_else(|| DeclError(format!("line {lineno}: item without sha256")))?;
                if sha256_hex.len() != 64 || !sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(DeclError(format!(
                        "line {lineno}: sha256 is not 64 hex digits"
                    )));
                }
                items.push(DeclItem {
                    sha256_hex: sha256_hex.to_ascii_lowercase(),
                    bytes: item_bytes
                        .ok_or_else(|| DeclError(format!("line {lineno}: item without bytes")))?,
                    origin_class: origin
                        .ok_or_else(|| DeclError(format!("line {lineno}: item without origin")))?,
                    origin_name: origin_name.unwrap_or_default(),
                    path: path
                        .ok_or_else(|| DeclError(format!("line {lineno}: item without path")))?,
                });
            } else if let Some(value) = line.strip_prefix("declared-by: ") {
                declared_by = Some(unescape_value(value)?);
            } else if let Some(value) = line.strip_prefix("created: ") {
                created = Some(unescape_value(value)?);
            } else if let Some(value) = line.strip_prefix("consumer: ") {
                consumer = Some(unescape_value(value)?);
            } else {
                return Err(DeclError(format!(
                    "line {lineno}: unrecognised declaration line"
                )));
            }
        }
        Ok(Declaration {
            declared_by: declared_by
                .ok_or_else(|| DeclError("declaration without declared-by".to_string()))?,
            created: created.ok_or_else(|| DeclError("declaration without created".to_string()))?,
            consumer: consumer
                .ok_or_else(|| DeclError("declaration without consumer".to_string()))?,
            items,
            file_sha256_hex: crate::sha256::sha256_hex(bytes),
        })
    }
}

/// One census entry: path relative to the root, byte size.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CensusEntry {
    rel_path: String,
    bytes: u64,
}

/// Enumeration A: depth-first walk, directory order as returned.
fn enumerate_a(root: &Path) -> Result<Vec<CensusEntry>, DeclError> {
    let mut out = Vec::new();
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| DeclError(format!("census read_dir {}: {e}", dir.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| DeclError(format!("census entry: {e}")))?;
            let file_type = entry
                .file_type()
                .map_err(|e| DeclError(format!("census file_type: {e}")))?;
            let path = entry.path();
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| DeclError("census path outside root".to_string()))?;
                let rel = rel
                    .to_str()
                    .ok_or_else(|| {
                        DeclError(format!("non-UTF-8 path in census: {}", path.display()))
                    })?
                    .to_string();
                let bytes = entry
                    .metadata()
                    .map_err(|e| DeclError(format!("census metadata: {e}")))?
                    .len();
                out.push(CensusEntry {
                    rel_path: rel,
                    bytes,
                });
            } else {
                return Err(DeclError(format!(
                    "census found a non-regular entry (symlink or special file): {} — resolve deliberately before declaring",
                    path.display()
                )));
            }
        }
    }
    Ok(out)
}

/// Enumeration B: recursive walk with entries visited in reverse
/// sorted order, sizes from a fresh metadata call — a mechanically
/// different traversal of the same tree.
fn enumerate_b(root: &Path) -> Result<Vec<CensusEntry>, DeclError> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<CensusEntry>) -> Result<(), DeclError> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|e| DeclError(format!("census read_dir {}: {e}", dir.display())))?
            .map(|e| {
                e.map(|e| e.path())
                    .map_err(|e| DeclError(format!("census entry: {e}")))
            })
            .collect::<Result<_, _>>()?;
        entries.sort_by(|a, b| b.cmp(a));
        for path in entries {
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| DeclError(format!("census metadata: {e}")))?;
            let file_type = meta.file_type();
            if file_type.is_dir() {
                walk(&path, root, out)?;
            } else if file_type.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| DeclError("census path outside root".to_string()))?;
                let rel = rel
                    .to_str()
                    .ok_or_else(|| {
                        DeclError(format!("non-UTF-8 path in census: {}", path.display()))
                    })?
                    .to_string();
                out.push(CensusEntry {
                    rel_path: rel,
                    bytes: meta.len(),
                });
            } else {
                return Err(DeclError(format!(
                    "census found a non-regular entry (symlink or special file): {} — resolve deliberately before declaring",
                    path.display()
                )));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

/// Census a root directory with two independent enumerations and
/// reconcile. Disagreement is a harness defect, reported as such —
/// never averaged over.
fn census_root(root: &Path) -> Result<Vec<CensusEntry>, DeclError> {
    let a = enumerate_a(root)?;
    let b = enumerate_b(root)?;
    let key = |entries: &[CensusEntry]| -> BTreeMap<String, u64> {
        entries
            .iter()
            .map(|e| (e.rel_path.clone(), e.bytes))
            .collect()
    };
    let (ka, kb) = (key(&a), key(&b));
    if ka != kb {
        return Err(DeclError(format!(
            "census disagreement between independent enumerations (A: {} entries, B: {} entries) — harness defect until reconciled",
            a.len(),
            b.len()
        )));
    }
    let mut entries = a;
    entries.sort_by(|x, y| x.rel_path.cmp(&y.rel_path));
    Ok(entries)
}

/// Stream-hash a file with bounded memory (1 MiB chunks).
pub fn hash_file(path: &Path) -> Result<(String, u64), DeclError> {
    let mut file =
        File::open(path).map_err(|e| DeclError(format!("open {}: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut total: u64 = 0;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| DeclError(format!("read {}: {e}", path.display())))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| DeclError("file size overflow".to_string()))?;
    }
    Ok((crate::sha256::hex(&hasher.finalize()), total))
}

/// Build a declaration over a root directory: reconciled census,
/// then a hash per file. Paths in the declaration are absolute (the
/// root is canonicalised first) so a declaration is unambiguous
/// wherever it is screened from.
pub fn build_declaration(
    root: &Path,
    declared_by: &str,
    created: &str,
    consumer: &str,
    origin_class: &str,
    origin_name: &str,
) -> Result<Declaration, DeclError> {
    if !ORIGIN_CLASSES.contains(&origin_class) {
        return Err(DeclError(format!(
            "origin class {origin_class:?} is not one of {ORIGIN_CLASSES:?}"
        )));
    }
    let root = root
        .canonicalize()
        .map_err(|e| DeclError(format!("canonicalise root {}: {e}", root.display())))?;
    let census = census_root(&root)?;
    let mut items = Vec::with_capacity(census.len());
    for entry in census {
        let full = root.join(&entry.rel_path);
        let (sha256_hex, bytes) = hash_file(&full)?;
        if bytes != entry.bytes {
            return Err(DeclError(format!(
                "file changed during declaration census: {} ({} bytes at census, {} hashed)",
                full.display(),
                entry.bytes,
                bytes
            )));
        }
        items.push(DeclItem {
            sha256_hex,
            bytes,
            origin_class: origin_class.to_string(),
            origin_name: origin_name.to_string(),
            path: full.to_string_lossy().into_owned(),
        });
    }
    Ok(Declaration {
        declared_by: declared_by.to_string(),
        created: created.to_string(),
        consumer: consumer.to_string(),
        items,
        file_sha256_hex: String::new(), // Set by the writer once rendered.
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_parse_round_trip() {
        let decl = Declaration {
            declared_by: "operator\tone".to_string(),
            created: "2026-12-09T00:00:00Z".to_string(),
            consumer: "fathom-intake".to_string(),
            items: vec![DeclItem {
                sha256_hex: "a".repeat(64),
                bytes: 42,
                origin_class: "corpus".to_string(),
                origin_name: "some/repo".to_string(),
                path: "/corpus/weird\tname.gguf".to_string(),
            }],
            file_sha256_hex: String::new(),
        };
        let rendered = decl.render();
        let parsed = Declaration::parse(rendered.as_bytes()).unwrap();
        assert_eq!(parsed.declared_by, decl.declared_by);
        assert_eq!(parsed.items.len(), 1);
        assert_eq!(parsed.items[0].path, "/corpus/weird\tname.gguf");
        assert_eq!(
            parsed.file_sha256_hex,
            crate::sha256::sha256_hex(rendered.as_bytes())
        );
    }

    #[test]
    fn parse_rejects_unknown_lines() {
        let bad =
            format!("{FORMAT_HEADER}\ndeclared-by: x\ncreated: y\nconsumer: z\nsurprise: 1\n");
        assert!(Declaration::parse(bad.as_bytes()).is_err());
    }
}
