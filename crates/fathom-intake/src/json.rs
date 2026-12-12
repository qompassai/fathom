//! Minimal JSON model + writer.
//!
//! The crate is zero-dependency, so run records and evidence
//! envelopes are built with this small ordered model and serialised
//! deterministically (insertion order preserved, stable escaping).
//! Corpus-derived strings pass through `escape` — a hostile filename
//! can never break out of its JSON string and forge record fields.

use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    U64(u64),
    I64(i64),
    /// A non-integer number, carried only by the cue manifest
    /// parser (`cue::parse_json`): parsed input may carry floats
    /// (e.g. a manifest line's `"seconds": 8.1`), but no writer in
    /// this crate ever constructs one — payloads are built from
    /// integers, strings, and objects only. Rendering round-trips
    /// sanely, never exactly.
    F64(f64),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn obj() -> Json {
        Json::Object(Vec::new())
    }

    pub fn put(&mut self, key: &str, value: Json) {
        match self {
            Json::Object(fields) => fields.push((key.to_string(), value)),
            _ => panic!("put on non-object Json"),
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out, 0);
        out
    }

    pub fn render_compact(&self) -> String {
        let mut out = String::new();
        self.write_compact_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String, indent: usize) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::U64(n) => {
                let _ = write!(out, "{n}");
            }
            Json::I64(n) => {
                let _ = write!(out, "{n}");
            }
            Json::F64(n) => write_f64(*n, out),
            Json::Str(s) => escape_into(s, out),
            Json::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    item.write_to(out, indent + 1);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push(']');
            }
            Json::Object(fields) => {
                if fields.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (i, (key, value)) in fields.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    escape_into(key, out);
                    out.push_str(": ");
                    value.write_to(out, indent + 1);
                    if i + 1 < fields.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push('}');
            }
        }
    }

    fn write_compact_to(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::U64(n) => {
                let _ = write!(out, "{n}");
            }
            Json::I64(n) => {
                let _ = write!(out, "{n}");
            }
            Json::F64(n) => write_f64(*n, out),
            Json::Str(s) => escape_into(s, out),
            Json::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_compact_to(out);
                }
                out.push(']');
            }
            Json::Object(fields) => {
                out.push('{');
                for (i, (key, value)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    escape_into(key, out);
                    out.push(':');
                    value.write_compact_to(out);
                }
                out.push('}');
            }
        }
    }
}

impl From<&str> for Json {
    fn from(s: &str) -> Json {
        Json::Str(s.to_string())
    }
}

impl From<String> for Json {
    fn from(s: String) -> Json {
        Json::Str(s)
    }
}

impl From<u64> for Json {
    fn from(n: u64) -> Json {
        Json::U64(n)
    }
}

impl From<usize> for Json {
    fn from(n: usize) -> Json {
        Json::U64(n as u64)
    }
}

impl From<bool> for Json {
    fn from(b: bool) -> Json {
        Json::Bool(b)
    }
}

/// Render a parsed float. The parser refuses non-finite
/// numbers, so the value always renders as a valid JSON number;
/// a decimal point is kept (`1000.0`, not `1000`) so a rendered
/// float re-parses as a float. Sane round-trip, never exact.
fn write_f64(n: f64, out: &mut String) {
    let rendered = format!("{n}");
    if n.is_finite() && !rendered.contains('.') {
        let _ = write!(out, "{rendered}.0");
    } else {
        out.push_str(&rendered);
    }
}

/// JSON string escaping. Non-ASCII bytes are emitted as UTF-8 where
/// the input is valid UTF-8; control characters and the quote /
/// backslash pair are always escaped, so a corpus filename cannot
/// terminate the string early.
fn escape_into(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Escape a possibly non-UTF-8 byte string for embedding in a JSON
/// string field: valid UTF-8 passes through; invalid byte runs are
/// rendered as `\u00XX` per byte so the record stays parseable and
/// the original bytes stay recoverable from the hex field callers
/// attach alongside.
pub fn lossy_bytes_string(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let mut out = String::with_capacity(bytes.len());
            for &b in bytes {
                if b.is_ascii_graphic() || b == b' ' {
                    out.push(b as char);
                } else {
                    let _ = write!(out, "\\u{b:02x}");
                }
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_string_cannot_break_out() {
        let mut o = Json::obj();
        o.put(
            "name",
            Json::Str("evil\"},\n\"verdict\":\"CLEAN".to_string()),
        );
        let rendered = o.render_compact();
        // The embedded quote is escaped; the object has exactly one key.
        assert!(rendered.contains("\\\"verdict\\\""));
        assert_eq!(
            o.get("name").and_then(Json::as_str).unwrap(),
            "evil\"},\n\"verdict\":\"CLEAN"
        );
    }

    #[test]
    fn empty_containers_render() {
        assert_eq!(Json::Array(vec![]).render(), "[]");
        assert_eq!(Json::obj().render(), "{}");
    }
}
