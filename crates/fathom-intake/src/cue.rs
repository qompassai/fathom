//! The fathom -> ardor translation cue (`fathom-translation-cue/1`).
//!
//! Programme record of record:
//! `~/workspace/fathom-ardor-cue-20261211/RECORD.md` (Owner
//! commission, 2026-12-11). When fathom's extraction of a game
//! completes — placement complete AND the manifest line appended
//! AND read-back verified — this verb cues ardor's translation
//! capability by writing one cue file per manifest line into the
//! ardor cue spool (`$XDG_DATA_HOME/ardor/translation-cues/` by
//! default), write-temp-then-rename, never torn.
//!
//! The gate is enforced here, not by driver convention: the verb
//! re-reads the manifest at emission time and refuses (a `CUE_*`
//! evidence envelope, nothing emitted) unless every gate clause
//! holds. A failed cue never fails the extraction — placement has
//! already happened and stands; re-running the cue is always safe
//! (idempotent: an identical payload returns the existing receipt
//! with the spool file untouched; a differing `cue_id` at the
//! same spool name is a `CUE_CONFLICT` refusal, never an
//! overwrite).
//!
//! No game content travels in the cue: ardor reads the placed
//! tree by path (`game_dir`).
//!
//! `cue_id` is a pure function of the cue's *content*, not of
//! where the tree happens to be staged: the canonical form the
//! id is taken over renders absolute paths under the staging
//! root (the deepest common directory ancestor of `game_dir`
//! and the manifest path) relative to that root, so identical
//! content staged at two different absolute locations yields
//! the identical `cue_id`. The payload written to the spool
//! keeps the real paths; only the hash input is normalized.

use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::envelope::Envelope;
use crate::json::Json;
use crate::sha256::sha256_hex;

/// The cue format string of record.
pub const CUE_FORMAT: &str = "fathom-translation-cue/1";

/// How a cue is selected in the manifest: by 1-based line
/// number, by slug, or by both (both must agree).
#[derive(Debug, Clone, Default)]
pub struct CueSelector {
    pub line: Option<u64>,
    pub slug: Option<String>,
}

/// A manifest line that has passed the cue gate, with the
/// facts the payload assembly (and the fingerprint caller)
/// needs.
#[derive(Debug, Clone)]
pub struct GatedLine {
    /// 1-based manifest line number.
    pub line: u64,
    pub slug: String,
    pub game_dir: PathBuf,
    /// The §3 sentence as recorded (the sentence of
    /// `screen_verdict` carrying the CLEARED marker).
    pub s3_text: String,
    /// The parsed manifest line, verbatim.
    pub fields: Json,
}

/// The outcome of a successful emission (or of an idempotent
/// re-emission, which returns the existing receipt).
#[derive(Debug, Clone)]
pub struct CueReceipt {
    pub cue_id: String,
    pub path: PathBuf,
    pub already_emitted: bool,
    pub payload: Json,
}

impl CueReceipt {
    pub fn to_json(&self) -> Json {
        let mut o = Json::obj();
        o.put("already_emitted", Json::from(self.already_emitted));
        o.put("cue_id", Json::from(self.cue_id.clone()));
        o.put("path", Json::from(self.path.display().to_string()));
        o.put(
            "slug",
            Json::from(
                self.payload
                    .get("slug")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
        );
        o.put("tool", Json::from("fathom-intake cue"));
        o
    }
}

fn refusal(code: &str, message: impl Into<String>, remediation: &str, details: Json) -> Envelope {
    Envelope::new(code, "cue.refusal", message, remediation, details)
}

fn details_with_line(line: u64) -> Json {
    let mut d = Json::obj();
    d.put("manifest_line", Json::from(line));
    d
}

/// Minimal JSON parser producing this crate's `Json` model.
///
/// The crate is zero-dependency and its `Json` type is a
/// writer-side model only; the cue gate must *read* manifest
/// lines (JSONL written by the extraction drivers) and spool
/// files, so the reader lives here. Numbers follow the full
/// JSON number grammar (integer, fraction, and exponent parts):
/// real manifest lines carry non-integer numbers (line 19's
/// `"seconds": 8.1` is the case of record), so an integer-only
/// reader refuses real input. Parsed numbers never flow into
/// the cue payload — the payload is constructed from integers,
/// strings, and objects only — so canonical `cue_id` rendering
/// is unaffected by float support here. A malformed number is
/// still a malformed-line refusal, never a silent rounding.
pub fn parse_json(text: &str) -> Result<Json, String> {
    let bytes = text.as_bytes();
    let mut pos = 0_usize;
    let value = parse_value(bytes, &mut pos)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(format!("trailing bytes at offset {pos}"));
    }
    Ok(value)
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn parse_value(bytes: &[u8], pos: &mut usize) -> Result<Json, String> {
    skip_ws(bytes, pos);
    match bytes.get(*pos) {
        Some(b'{') => {
            *pos += 1;
            let mut obj = Json::obj();
            skip_ws(bytes, pos);
            if bytes.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(obj);
            }
            loop {
                let key = match parse_value(bytes, pos)? {
                    Json::Str(s) => s,
                    _ => return Err(format!("object key is not a string at offset {pos}")),
                };
                skip_ws(bytes, pos);
                if bytes.get(*pos) != Some(&b':') {
                    return Err(format!("expected ':' at offset {pos}"));
                }
                *pos += 1;
                let value = parse_value(bytes, pos)?;
                obj.put(&key, value);
                skip_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        return Ok(obj);
                    }
                    _ => return Err(format!("expected ',' or '}}' at offset {pos}")),
                }
            }
        }
        Some(b'[') => {
            *pos += 1;
            let mut items = Vec::new();
            skip_ws(bytes, pos);
            if bytes.get(*pos) == Some(&b']') {
                *pos += 1;
                return Ok(Json::Array(items));
            }
            loop {
                items.push(parse_value(bytes, pos)?);
                skip_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => {
                        *pos += 1;
                        return Ok(Json::Array(items));
                    }
                    _ => return Err(format!("expected ',' or ']' at offset {pos}")),
                }
            }
        }
        Some(b'"') => Ok(Json::Str(parse_string(bytes, pos)?)),
        Some(b't') => {
            expect_literal(bytes, pos, "true")?;
            Ok(Json::Bool(true))
        }
        Some(b'f') => {
            expect_literal(bytes, pos, "false")?;
            Ok(Json::Bool(false))
        }
        Some(b'n') => {
            expect_literal(bytes, pos, "null")?;
            Ok(Json::Null)
        }
        Some(b'-') | Some(b'0'..=b'9') => parse_number(bytes, pos),
        _ => Err(format!("unexpected byte at offset {pos}")),
    }
}

fn expect_literal(bytes: &[u8], pos: &mut usize, literal: &str) -> Result<(), String> {
    if bytes[*pos..].starts_with(literal.as_bytes()) {
        *pos += literal.len();
        Ok(())
    } else {
        Err(format!("bad literal at offset {pos}"))
    }
}

/// Parse one JSON number, full grammar:
/// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
/// A number with no fraction or exponent keeps the exact
/// integer model (`U64` / `I64`); a number with either parses
/// to `F64` (finite only — an overflowing exponent is out of
/// range, not infinity). Anything off-grammar (`1e`, `1.`,
/// `01`, a lone `-`) is an error, so malformed input still
/// refuses fail-closed.
fn parse_number(bytes: &[u8], pos: &mut usize) -> Result<Json, String> {
    let start = *pos;
    let malformed = || format!("malformed number at offset {start}");
    if bytes.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    // Integer part: a single `0`, or a non-zero digit run.
    match bytes.get(*pos) {
        Some(b'0') => *pos += 1,
        Some(b'1'..=b'9') => {
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
        }
        _ => return Err(malformed()),
    }
    let mut is_float = false;
    // Fraction part: '.' must be followed by at least one digit.
    if bytes.get(*pos) == Some(&b'.') {
        is_float = true;
        *pos += 1;
        if !matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            return Err(malformed());
        }
        while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
    }
    // Exponent part: 'e'/'E', an optional sign, then digits.
    if matches!(bytes.get(*pos), Some(b'e') | Some(b'E')) {
        is_float = true;
        *pos += 1;
        if matches!(bytes.get(*pos), Some(b'+') | Some(b'-')) {
            *pos += 1;
        }
        if !matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            return Err(malformed());
        }
        while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
    }
    let text = std::str::from_utf8(&bytes[start..*pos]).map_err(|_| "bad number".to_string())?;
    if is_float {
        return text
            .parse::<f64>()
            .ok()
            .filter(|n: &f64| n.is_finite())
            .map(Json::F64)
            .ok_or_else(|| format!("number out of range at offset {start}"));
    }
    if text.starts_with('-') {
        text.parse::<i64>()
            .map(Json::I64)
            .map_err(|_| format!("number out of range at offset {start}"))
    } else {
        text.parse::<u64>()
            .map(Json::U64)
            .map_err(|_| format!("number out of range at offset {start}"))
    }
}

fn parse_string(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    // Caller has positioned us at the opening quote.
    *pos += 1;
    let mut out = String::new();
    loop {
        match bytes.get(*pos) {
            None => return Err("unterminated string".to_string()),
            Some(b'"') => {
                *pos += 1;
                return Ok(out);
            }
            Some(b'\\') => {
                *pos += 1;
                match bytes.get(*pos) {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'b') => out.push('\u{08}'),
                    Some(b'f') => out.push('\u{0c}'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'u') => {
                        let hi = parse_hex4(bytes, pos)?;
                        if (0xD800..0xDC00).contains(&hi) {
                            // High surrogate: a low surrogate must follow.
                            if bytes.get(*pos + 1) == Some(&b'\\')
                                && bytes.get(*pos + 2) == Some(&b'u')
                            {
                                *pos += 2;
                                let lo = parse_hex4(bytes, pos)?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("bad surrogate pair".to_string());
                                }
                                let cp = 0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                out.push(
                                    char::from_u32(cp)
                                        .ok_or_else(|| "bad code point".to_string())?,
                                );
                            } else {
                                return Err("lone high surrogate".to_string());
                            }
                        } else {
                            out.push(
                                char::from_u32(hi).ok_or_else(|| "bad code point".to_string())?,
                            );
                        }
                    }
                    _ => return Err(format!("bad escape at offset {pos}")),
                }
                *pos += 1;
            }
            Some(_) => {
                // Copy one UTF-8 encoded character verbatim.
                let rest = &bytes[*pos..];
                let s = std::str::from_utf8(rest).map_err(|_| "invalid UTF-8".to_string())?;
                let ch = s.chars().next().ok_or_else(|| "empty".to_string())?;
                out.push(ch);
                *pos += ch.len_utf8();
            }
        }
    }
}

/// Parse the 4 hex digits of a `\uXXXX` escape; `pos` sits at
/// the `u`, and is left on the last hex digit.
fn parse_hex4(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let mut value: u32 = 0;
    for k in 1..=4 {
        let b = bytes
            .get(*pos + k)
            .ok_or_else(|| "short \\u escape".to_string())?;
        let digit = (*b as char)
            .to_digit(16)
            .ok_or_else(|| "bad \\u escape".to_string())?;
        value = value * 16 + digit;
    }
    *pos += 4;
    Ok(value)
}

/// The §3 gate over one `screen_verdict` prose value.
///
/// CLEARED is checked before any EXCLUDED marker (record of
/// record): a prose carrying an `S3 CLEARED` / `§3 CLEARED`
/// sentence passes and yields that sentence; anything else —
/// absent, ambiguous, EXCLUDED — is `CUE_S3_NOT_CLEARED`,
/// fail-closed.
fn s3_sentence(screen_verdict: &str) -> Option<String> {
    for marker in ["S3 CLEARED", "§3 CLEARED"] {
        if let Some(at) = screen_verdict.find(marker) {
            // Expand to the sentence carrying the marker:
            // back to just after the previous '.', forward to
            // the next '.' (inclusive), trimmed.
            let start = screen_verdict[..at].rfind('.').map(|i| i + 1).unwrap_or(0);
            let end = screen_verdict[at..]
                .find('.')
                .map(|i| at + i + 1)
                .unwrap_or(screen_verdict.len());
            return Some(screen_verdict[start..end].trim().to_string());
        }
    }
    None
}

/// Read the manifest and apply the cue gate for `selector`.
///
/// Gate (all must hold, checked from the manifest line itself):
/// the line exists (and its slug matches the requested slug
/// when both are given); `status` == `OK` and `extract_rc` ==
/// 0; the §3 sentence is CLEARED; `game_dir` exists on disk
/// and is a directory.
pub fn load_gated_line(config: &Config, selector: &CueSelector) -> Result<GatedLine, Envelope> {
    if selector.line.is_none() && selector.slug.is_none() {
        return Err(refusal(
            "CUE_NO_SELECTOR",
            "no cue selector: a manifest line number or a slug is required",
            "Name the extraction by --line N or --slug SLUG.",
            Json::obj(),
        ));
    }
    let manifest_path = config.cue_manifest_path.clone();
    let text = std::fs::read_to_string(&manifest_path).map_err(|e| {
        refusal(
            "CUE_MANIFEST_UNREADABLE",
            format!("manifest {} cannot be read: {e}", manifest_path.display()),
            "Check the manifest path (config cue_manifest_path / FATHOM_INTAKE_CUE_MANIFEST_PATH).",
            Json::obj(),
        )
    })?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let (line_no, fields) = select_line(&lines, selector, &manifest_path)?;
    let slug = fields
        .get("slug")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    if let (Some(want), Some(_)) = (&selector.slug, selector.line)
        && slug != *want
    {
        return Err(refusal(
            "CUE_SLUG_MISMATCH",
            format!("manifest line {line_no} is slug {slug:?}, not the requested {want:?}"),
            "Re-run with the line's own slug, or select by slug alone.",
            details_with_line(line_no),
        ));
    }
    let status = fields.get("status").and_then(Json::as_str).unwrap_or("");
    let extract_rc = match fields.get("extract_rc") {
        Some(Json::U64(n)) => *n as i64,
        Some(Json::I64(n)) => *n,
        _ => -1,
    };
    if status != "OK" || extract_rc != 0 {
        let mut d = details_with_line(line_no);
        d.put("status", Json::from(status.to_string()));
        d.put("extract_rc", Json::I64(extract_rc));
        return Err(refusal(
            "CUE_STATUS_NOT_OK",
            format!(
                "manifest line {line_no} does not record a completed extraction (status {status:?}, extract_rc {extract_rc})"
            ),
            "Cue only a placed, manifest-recorded extraction (status OK, extract_rc 0).",
            d,
        ));
    }
    let screen_verdict = fields
        .get("screen_verdict")
        .and_then(Json::as_str)
        .unwrap_or("");
    let s3_text = s3_sentence(screen_verdict).ok_or_else(|| {
        refusal(
            "CUE_S3_NOT_CLEARED",
            format!(
                "manifest line {line_no} carries no S3 CLEARED sentence in its screen_verdict; the §3 status is not CLEARED of record"
            ),
            "A title whose §3 status is not CLEARED of record never cues; resolve the §3 determination first.",
            details_with_line(line_no),
        )
    })?;
    let game_dir_raw = fields.get("game_dir").and_then(Json::as_str).unwrap_or("");
    let game_dir = PathBuf::from(game_dir_raw);
    if !game_dir.is_dir() {
        let mut d = details_with_line(line_no);
        d.put("game_dir", Json::from(game_dir_raw.to_string()));
        return Err(refusal(
            "CUE_GAME_DIR_MISSING",
            format!(
                "manifest line {line_no} names game_dir {game_dir_raw:?}, which does not exist on disk as a directory"
            ),
            "The placed tree must exist at the manifest's game_dir before a cue can name it.",
            d,
        ));
    }
    Ok(GatedLine {
        line: line_no,
        slug,
        game_dir,
        s3_text,
        fields,
    })
}

fn select_line(
    lines: &[&str],
    selector: &CueSelector,
    manifest_path: &Path,
) -> Result<(u64, Json), Envelope> {
    let parse_at = |index: usize| -> Result<Json, Envelope> {
        parse_json(lines[index]).map_err(|e| {
            refusal(
                "CUE_MANIFEST_MALFORMED",
                format!(
                    "manifest {} line {} does not parse: {e}",
                    manifest_path.display(),
                    index + 1
                ),
                "The manifest is machine-written JSONL; repair the named line by hand.",
                details_with_line((index + 1) as u64),
            )
        })
    };
    if let Some(line) = selector.line {
        if line == 0 || line as usize > lines.len() {
            return Err(refusal(
                "CUE_LINE_NOT_FOUND",
                format!(
                    "manifest {} has {} lines; line {line} does not exist",
                    manifest_path.display(),
                    lines.len()
                ),
                "Name a 1-based manifest line that exists.",
                details_with_line(line),
            ));
        }
        let fields = parse_at((line - 1) as usize)?;
        return Ok((line, fields));
    }
    let want = selector.slug.as_deref().unwrap_or("");
    for (index, _) in lines.iter().enumerate() {
        let fields = parse_at(index)?;
        if fields.get("slug").and_then(Json::as_str) == Some(want) {
            return Ok(((index + 1) as u64, fields));
        }
    }
    Err(refusal(
        "CUE_LINE_NOT_FOUND",
        format!(
            "manifest {} carries no line with slug {want:?}",
            manifest_path.display()
        ),
        "Name a slug the manifest records, or select by line number.",
        Json::obj(),
    ))
}

/// Recursively sort an object's keys (arrays keep their
/// order): the canonical form `cue_id` is taken over.
fn canonicalize(value: &Json) -> Json {
    match value {
        Json::Object(fields) => {
            let mut sorted: Vec<(String, Json)> = fields
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize(v)))
                .collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            Json::Object(sorted)
        }
        Json::Array(items) => Json::Array(items.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

/// The engine object the payload carries, projected from the
/// caller's fingerprint to exactly the fields of record
/// (`evidence`, `name`, `runtime_class`, `variant`,
/// `version`), alphabetical. A field the fingerprint did not
/// supply records null — never invented.
fn engine_payload(engine: &Json) -> Json {
    let mut o = Json::obj();
    for key in ["evidence", "name", "runtime_class", "variant", "version"] {
        o.put(key, engine.get(key).cloned().unwrap_or(Json::Null));
    }
    o
}

/// The staging root a cue's locations are normalized
/// against: the deepest common directory ancestor of
/// `game_dir` and the manifest path. Identical content staged
/// anywhere shares the same layout *below* this root, so
/// rendering paths relative to it erases the staging location
/// while keeping every content-bearing distinction. When the
/// two share nothing but the filesystem root, `game_dir`
/// itself is the root (only paths at or under it normalize).
fn staging_root(game_dir: &Path, manifest_path: &Path) -> PathBuf {
    let mut root = PathBuf::new();
    for (a, b) in game_dir.components().zip(manifest_path.components()) {
        if a != b {
            break;
        }
        root.push(a.as_os_str());
    }
    if root.as_os_str().is_empty() || root == Path::new("/") {
        return game_dir.to_path_buf();
    }
    root
}

/// Render `value` with every absolute-path string at or under
/// `root` made relative to `root` (the root itself renders as
/// "."). Strings that are not absolute paths, and absolute
/// paths outside `root`, pass through untouched — they carry
/// no staging location. Applied recursively so every field
/// that carries a staged path (`game_dir`, `manifest.path`,
/// and any manifest field pointing into the staged tree) is
/// normalized consistently.
fn normalize_paths(value: &Json, root: &Path) -> Json {
    match value {
        Json::Object(fields) => Json::Object(
            fields
                .iter()
                .map(|(k, v)| (k.clone(), normalize_paths(v, root)))
                .collect(),
        ),
        Json::Array(items) => Json::Array(items.iter().map(|v| normalize_paths(v, root)).collect()),
        Json::Str(text) => {
            let path = Path::new(text.as_str());
            if path.is_absolute() {
                if path == root {
                    return Json::from(".");
                }
                if let Ok(rel) = path.strip_prefix(root) {
                    return Json::from(rel.display().to_string());
                }
            }
            value.clone()
        }
        other => other.clone(),
    }
}

/// The canonical form `cue_id` is taken over: keys sorted at
/// every level, then paths normalized against the staging
/// root. `game_dir` is read back out of the payload itself so
/// the recomputation from a written cue (the stability test)
/// derives the identical root.
fn canonical_for_id(payload_without_id: &Json, manifest_path: &Path) -> Json {
    let game_dir = payload_without_id
        .get("game_dir")
        .and_then(Json::as_str)
        .unwrap_or("");
    let root = staging_root(Path::new(game_dir), manifest_path);
    normalize_paths(&canonicalize(payload_without_id), &root)
}

fn copy_field(fields: &Json, key: &str) -> Json {
    fields.get(key).cloned().unwrap_or(Json::Null)
}

/// Emit the cue for `selector`: gate, payload assembly,
/// `cue_id`, spool write. `engine` is the caller's
/// fathom-native fingerprint over the placed tree (the CLI
/// surfaces compose the two crates; this module stays
/// fingerprint-agnostic). `emitted_unix` is supplied by the
/// caller so library tests are deterministic; it is excluded
/// from `cue_id`.
pub fn emit_cue(
    config: &Config,
    selector: &CueSelector,
    engine: &Json,
    emitted_unix: u64,
) -> Result<CueReceipt, Envelope> {
    let gated = load_gated_line(config, selector)?;
    let fields = &gated.fields;

    // Payload assembly: fields exactly as the contract lists,
    // inserted in alphabetical order at every level.
    let mut census = Json::obj();
    census.put("extracted_bytes", copy_field(fields, "extracted_bytes"));
    census.put("extracted_files", copy_field(fields, "extracted_files"));
    census.put("proof_artefact", copy_field(fields, "sibling_proof"));
    census.put("screen_run", copy_field(fields, "screen_run"));
    census.put("screen_verdict", copy_field(fields, "screen_verdict"));

    let mut manifest_ref = Json::obj();
    manifest_ref.put("line", Json::from(gated.line));
    manifest_ref.put(
        "path",
        Json::from(config.cue_manifest_path.display().to_string()),
    );

    let mut payload = Json::obj();
    payload.put("archive_bytes", copy_field(fields, "archive_bytes"));
    payload.put("census", census);
    payload.put("declaration_sha256", copy_field(fields, "sha256"));
    payload.put(
        "emitted_by",
        Json::from(format!("fathom-intake cue {}", env!("CARGO_PKG_VERSION"))),
    );
    payload.put("emitted_unix", Json::from(emitted_unix));
    payload.put("engine", engine_payload(engine));
    payload.put("format", Json::from(CUE_FORMAT));
    payload.put("game_dir", Json::from(gated.game_dir.display().to_string()));
    payload.put("manifest", manifest_ref);
    payload.put("s3_status", Json::from("CLEARED"));
    payload.put("s3_text", Json::from(gated.s3_text.clone()));
    payload.put("slug", Json::from(gated.slug.clone()));
    payload.put("source_archive", copy_field(fields, "archive"));

    // cue_id: SHA-256 of the canonical payload — every field
    // except cue_id and emitted_unix, keys sorted at every
    // level, paths normalized against the staging root (see
    // `canonical_for_id`), compact rendering.
    let canonical_source = {
        let mut without = Json::obj();
        if let Json::Object(all) = &payload {
            for (key, value) in all {
                if key != "emitted_unix" {
                    without.put(key, value.clone());
                }
            }
        }
        canonical_for_id(&without, &config.cue_manifest_path)
    };
    let cue_id = sha256_hex(canonical_source.render_compact().as_bytes());

    // Insert cue_id in its alphabetical position (after census).
    let mut full = Json::obj();
    if let Json::Object(all) = &payload {
        for (key, value) in all {
            full.put(key, value.clone());
            if key == "census" {
                full.put("cue_id", Json::from(cue_id.clone()));
            }
        }
    }
    let payload = full;

    let file_name = format!("cue-{:04}-{}.json", gated.line, gated.slug);
    let spool_dir = config.cue_spool_dir.clone();
    let dest = spool_dir.join(&file_name);

    if dest.is_file() {
        let existing_text = std::fs::read_to_string(&dest).map_err(|e| {
            refusal(
                "CUE_SPOOL_WRITE_FAILED",
                format!("existing cue {} cannot be read: {e}", dest.display()),
                "Inspect the spool file by hand; the cue never overwrites it.",
                details_with_line(gated.line),
            )
        })?;
        let existing = parse_json(&existing_text).map_err(|e| {
            refusal(
                "CUE_CONFLICT",
                format!(
                    "spool file {} exists but does not parse ({e}); refusing to overwrite it",
                    dest.display()
                ),
                "Inspect the spool file by hand; the cue never overwrites it.",
                details_with_line(gated.line),
            )
        })?;
        let existing_id = existing
            .get("cue_id")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        if existing_id == cue_id {
            return Ok(CueReceipt {
                cue_id,
                path: dest,
                already_emitted: true,
                payload: existing,
            });
        }
        let mut d = details_with_line(gated.line);
        d.put("existing_cue_id", Json::from(existing_id));
        d.put("new_cue_id", Json::from(cue_id.clone()));
        return Err(refusal(
            "CUE_CONFLICT",
            format!(
                "spool file {} already carries a different cue_id; the spool is never overwritten",
                dest.display()
            ),
            "Reconcile the manifest line and the existing cue by hand; one cue per manifest line.",
            d,
        ));
    }

    std::fs::create_dir_all(&spool_dir).map_err(|e| {
        refusal(
            "CUE_SPOOL_WRITE_FAILED",
            format!("cue spool {} cannot be created: {e}", spool_dir.display()),
            "Check the spool path (config cue_spool_dir / FATHOM_INTAKE_CUE_SPOOL_DIR).",
            details_with_line(gated.line),
        )
    })?;
    // Write-temp-then-rename: a cue file is never torn.
    let tmp = spool_dir.join(format!(".{file_name}.tmp-{}", std::process::id()));
    let rendered = format!("{}\n", payload.render());
    std::fs::write(&tmp, &rendered).map_err(|e| {
        refusal(
            "CUE_SPOOL_WRITE_FAILED",
            format!("cue temp file {} cannot be written: {e}", tmp.display()),
            "Check the spool directory's writability.",
            details_with_line(gated.line),
        )
    })?;
    std::fs::rename(&tmp, &dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        refusal(
            "CUE_SPOOL_WRITE_FAILED",
            format!(
                "cue file {} cannot be renamed into place: {e}",
                dest.display()
            ),
            "Check the spool directory's writability.",
            details_with_line(gated.line),
        )
    })?;
    Ok(CueReceipt {
        cue_id,
        path: dest,
        already_emitted: false,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const EMITTED: u64 = 1_765_000_000;

    fn engine_fixture() -> Json {
        let mut e = Json::obj();
        e.put(
            "evidence",
            Json::Array(vec![Json::from(
                "Unity data directory 'game_data' with 'game_data/globalgamemanagers'",
            )]),
        );
        e.put("name", Json::from("unity"));
        e.put("runtime_class", Json::from("mono"));
        e.put("variant", Json::from("unity"));
        e.put("version", Json::from("2020.3.45f1"));
        e
    }

    /// One fixture world: a placed tree, a manifest with one
    /// line per case, and a spool dir, all under a temp root.
    struct World {
        root: PathBuf,
        game_dir: PathBuf,
        config: Config,
    }

    fn world(test_name: &str, manifest_lines: &[String]) -> World {
        let root = std::env::temp_dir().join(format!(
            "fathom-cue-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let game_dir = root.join("placed").join("fixture-game");
        fs::create_dir_all(game_dir.join("Fixture_Data").join("Managed")).unwrap();
        fs::write(
            game_dir.join("Fixture_Data").join("globalgamemanagers"),
            b"head 2020.3.45f1c1 tail",
        )
        .unwrap();
        let manifest = root.join("manifest.jsonl");
        fs::write(&manifest, manifest_lines.join("\n") + "\n").unwrap();
        let mut config = Config::default_with_xdg();
        config.cue_manifest_path = manifest;
        config.cue_spool_dir = root.join("spool");
        World {
            root,
            game_dir,
            config,
        }
    }

    fn manifest_line(game_dir: &Path, overrides: &[(&str, Json)]) -> String {
        let mut o = Json::obj();
        o.put("slug", Json::from("fixture-game"));
        o.put("game_dir", Json::from(game_dir.display().to_string()));
        o.put("archive", Json::from("/holdings/fixture.7z"));
        o.put("archive_bytes", Json::from(123_456_u64));
        o.put("sha256", Json::from("a".repeat(64)));
        o.put("tool", Json::from("fathom-intake"));
        o.put("extract_rc", Json::from(0_u64));
        o.put("status", Json::from("OK"));
        o.put("extracted_files", Json::from(42_u64));
        o.put("extracted_bytes", Json::from(987_654_u64));
        o.put("seconds", Json::from(7_u64));
        o.put("screen_run", Json::from("run-1"));
        o.put(
            "screen_verdict",
            Json::from(
                "Screen passed. Sibling proof held. §3 determination: S3 CLEARED for translation. End of verdict.",
            ),
        );
        o.put("sibling_proof", Json::from("/proofs/fixture.json"));
        if let Json::Object(fields) = &mut o {
            for (key, value) in overrides {
                if let Some(slot) = fields.iter_mut().find(|(k, _)| k == key) {
                    slot.1 = value.clone();
                } else {
                    fields.push((key.to_string(), value.clone()));
                }
            }
        }
        o.render_compact()
    }

    fn by_line(line: u64) -> CueSelector {
        CueSelector {
            line: Some(line),
            slug: None,
        }
    }

    // ---- validation half ----

    #[test]
    fn emit_happy_path() {
        let w = world("happy", &[]);
        let line = manifest_line(&w.game_dir, &[]);
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let receipt = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED).unwrap();
        assert!(!receipt.already_emitted);
        assert_eq!(receipt.cue_id.len(), 64);
        assert!(receipt.path.is_file());
        assert_eq!(
            receipt.path.file_name().unwrap().to_string_lossy(),
            "cue-0001-fixture-game.json"
        );
        let p = &receipt.payload;
        assert_eq!(p.get("format").and_then(Json::as_str), Some(CUE_FORMAT));
        assert_eq!(p.get("slug").and_then(Json::as_str), Some("fixture-game"));
        assert_eq!(p.get("s3_status").and_then(Json::as_str), Some("CLEARED"));
        assert_eq!(
            p.get("s3_text").and_then(Json::as_str),
            Some("§3 determination: S3 CLEARED for translation.")
        );
        assert_eq!(
            p.get("engine")
                .and_then(|e| e.get("runtime_class"))
                .and_then(Json::as_str),
            Some("mono")
        );
        assert_eq!(
            p.get("census")
                .and_then(|c| c.get("proof_artefact"))
                .and_then(Json::as_str),
            Some("/proofs/fixture.json")
        );
        assert_eq!(
            p.get("manifest").and_then(|m| m.get("line")),
            Some(&Json::U64(1))
        );
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn emit_by_slug_selector() {
        let w = world("slug", &[]);
        let line = manifest_line(&w.game_dir, &[]);
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let receipt = emit_cue(
            &w.config,
            &CueSelector {
                line: None,
                slug: Some("fixture-game".to_string()),
            },
            &engine_fixture(),
            EMITTED,
        )
        .unwrap();
        assert_eq!(
            receipt.payload.get("slug").and_then(Json::as_str),
            Some("fixture-game")
        );
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn idempotent_reemit_is_byte_identical() {
        let w = world("idem", &[]);
        let line = manifest_line(&w.game_dir, &[]);
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let first = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED).unwrap();
        let bytes_first = fs::read(&first.path).unwrap();
        // A later emission time must not change the cue: it is
        // excluded from cue_id, and the file is untouched.
        let second = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED + 999).unwrap();
        assert!(second.already_emitted);
        assert_eq!(second.cue_id, first.cue_id);
        assert_eq!(fs::read(&first.path).unwrap(), bytes_first);
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn cue_id_is_stable_and_canonical() {
        let w = world("stable", &[]);
        let line = manifest_line(&w.game_dir, &[]);
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let a = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED).unwrap();
        // Recompute from the payload on disk, excluding cue_id
        // and emitted_unix, keys sorted at every level.
        let on_disk = parse_json(&fs::read_to_string(&a.path).unwrap()).unwrap();
        let mut without = Json::obj();
        if let Json::Object(fields) = &on_disk {
            for (k, v) in fields {
                if k != "cue_id" && k != "emitted_unix" {
                    without.put(k, v.clone());
                }
            }
        }
        let manifest_path = on_disk
            .get("manifest")
            .and_then(|m| m.get("path"))
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let recomputed = sha256_hex(
            canonical_for_id(&without, Path::new(&manifest_path))
                .render_compact()
                .as_bytes(),
        );
        assert_eq!(recomputed, a.cue_id);
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn cue_id_is_location_independent() {
        // Identical cue content staged at two different
        // absolute roots must produce the identical cue_id:
        // the id is a function of the content, not the
        // staging location (twin-run grading compares ids
        // across fresh sandboxes).
        let wa = world("twin-a", &[]);
        let line_a = manifest_line(&wa.game_dir, &[]);
        fs::write(&wa.config.cue_manifest_path, format!("{line_a}\n")).unwrap();
        let a = emit_cue(&wa.config, &by_line(1), &engine_fixture(), EMITTED).unwrap();

        let wb = world("twin-b", &[]);
        let line_b = manifest_line(&wb.game_dir, &[]);
        fs::write(&wb.config.cue_manifest_path, format!("{line_b}\n")).unwrap();
        let b = emit_cue(&wb.config, &by_line(1), &engine_fixture(), EMITTED).unwrap();

        // Sanity: the payloads really do carry different
        // absolute paths; only the ids must agree.
        assert_ne!(
            a.payload.get("game_dir").and_then(Json::as_str),
            b.payload.get("game_dir").and_then(Json::as_str)
        );
        assert_eq!(a.cue_id, b.cue_id);
        fs::remove_dir_all(&wa.root).ok();
        fs::remove_dir_all(&wb.root).ok();
    }

    // ---- adversarial half ----

    #[test]
    fn refusal_missing_line() {
        let w = world("missing", &[]);
        let line = manifest_line(&w.game_dir, &[]);
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let err = emit_cue(&w.config, &by_line(9), &engine_fixture(), EMITTED).unwrap_err();
        assert_eq!(err.code, "CUE_LINE_NOT_FOUND");
        assert!(!w.config.cue_spool_dir.exists());
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn refusal_slug_mismatch() {
        let w = world("mismatch", &[]);
        let line = manifest_line(&w.game_dir, &[]);
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let err = emit_cue(
            &w.config,
            &CueSelector {
                line: Some(1),
                slug: Some("other-game".to_string()),
            },
            &engine_fixture(),
            EMITTED,
        )
        .unwrap_err();
        assert_eq!(err.code, "CUE_SLUG_MISMATCH");
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn refusal_status_not_ok() {
        let w = world("status", &[]);
        let line = manifest_line(
            &w.game_dir,
            &[
                ("status", Json::from("FAILED")),
                ("extract_rc", Json::from(3_u64)),
            ],
        );
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let err = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED).unwrap_err();
        assert_eq!(err.code, "CUE_STATUS_NOT_OK");
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn refusal_s3_absent() {
        let w = world("s3absent", &[]);
        let line = manifest_line(
            &w.game_dir,
            &[("screen_verdict", Json::from("Screen passed. Proof held."))],
        );
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let err = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED).unwrap_err();
        assert_eq!(err.code, "CUE_S3_NOT_CLEARED");
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn refusal_s3_excluded() {
        let w = world("s3excluded", &[]);
        let line = manifest_line(
            &w.game_dir,
            &[(
                "screen_verdict",
                Json::from(
                    "Screen passed. §3 determination: S3 EXCLUDED under the minority trigger.",
                ),
            )],
        );
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let err = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED).unwrap_err();
        assert_eq!(err.code, "CUE_S3_NOT_CLEARED");
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn refusal_game_dir_missing() {
        let w = world("nodir", &[]);
        let line = manifest_line(Path::new("/nonexistent/fixture-game"), &[]);
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let err = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED).unwrap_err();
        assert_eq!(err.code, "CUE_GAME_DIR_MISSING");
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn refusal_conflict_never_overwrites() {
        let w = world("conflict", &[]);
        let line = manifest_line(&w.game_dir, &[]);
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let first = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED).unwrap();
        let bytes_first = fs::read(&first.path).unwrap();
        // Same line, different fingerprint facts: a differing
        // cue_id at the same spool name refuses, file untouched.
        let mut other_engine = engine_fixture();
        if let Json::Object(fields) = &mut other_engine {
            for (k, v) in fields.iter_mut() {
                if k == "version" {
                    *v = Json::from("1999.1.1f1");
                }
            }
        }
        let err = emit_cue(&w.config, &by_line(1), &other_engine, EMITTED).unwrap_err();
        assert_eq!(err.code, "CUE_CONFLICT");
        assert_eq!(fs::read(&first.path).unwrap(), bytes_first);
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn parser_round_trips_manifest_shapes() {
        let parsed =
            parse_json("{\"a\":1,\"b\":\"x\\n\\u00a73\",\"c\":[true,null,-4],\"d\":{\"e\":\"f\"}}")
                .unwrap();
        assert_eq!(parsed.get("a"), Some(&Json::U64(1)));
        assert_eq!(parsed.get("b").and_then(Json::as_str), Some("x\n§3"));
        assert!(parse_json("{\"a\":}").is_err());
        assert!(parse_json("not json").is_err());
    }

    // ---- float regression (proof-found, 2026-12-11) ----
    //
    // The end-to-end proof against the real manifest refused
    // line 19 with CUE_MANIFEST_MALFORMED ("non-integer number
    // at offset 475"): the parser was integer-only and the real
    // line carries `"seconds": 8.1`. The fixture manifest had
    // no float field, so the battery passed while real input
    // refused. The tests below pin both halves of the cure.

    /// True when any node of the value is a float. Payloads
    /// are built from integers, strings, and objects only
    /// (see `json::Json::F64`), so a float anywhere in a
    /// payload means a parsed input number leaked into it.
    fn contains_float(value: &Json) -> bool {
        match value {
            Json::F64(_) => true,
            Json::Array(items) => items.iter().any(contains_float),
            Json::Object(fields) => fields.iter().any(|(_, v)| contains_float(v)),
            _ => false,
        }
    }

    #[test]
    fn emit_real_line19_shape_with_float_seconds() {
        // Modelled on the real manifest line 19
        // (domestic-rhapsody): a float `seconds`, the nested
        // screen_verdict prose carrying the screen verdict, the
        // sibling-proof outcome, and the S3 CLEARED sentence.
        let w = world("floatseconds", &[]);
        let line = manifest_line(
            &w.game_dir,
            &[
                ("seconds", Json::F64(8.1)),
                (
                    "screen_verdict",
                    Json::from(
                        "SCREEN_CLEARED (archive Fixture.rar, intake_screen run r1) + sibling-identity proof PROVEN: 250 inherited + 6 class-covered, 0 held. S3 CLEARED by Owner ruling (the context is recorded).",
                    ),
                ),
            ],
        );
        // The fixture line as written really carries the float.
        assert!(line.contains("\"seconds\":8.1"), "fixture line: {line}");
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let receipt = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED).unwrap();
        assert!(!receipt.already_emitted);
        assert_eq!(
            receipt.payload.get("s3_status").and_then(Json::as_str),
            Some("CLEARED")
        );
        assert_eq!(
            receipt
                .payload
                .get("census")
                .and_then(|c| c.get("extracted_files")),
            Some(&Json::U64(42))
        );
        // Parsed numbers never flow into the payload: no
        // `seconds` field, and no float anywhere in it.
        // Checked structurally, not by substring: the payload
        // carries the emitter's version stamp as a string
        // ("fathom-intake cue 0.8.1" at the 0.8.1 sweep), and
        // a substring scan for "8.1" false-fires on it. The
        // invariant is that no F64 node exists in the payload.
        assert_eq!(receipt.payload.get("seconds"), None);
        assert!(!contains_float(&receipt.payload));
        fs::remove_dir_all(&w.root).ok();
    }

    #[test]
    fn parser_accepts_exponents_and_negative_fractions() {
        let parsed = parse_json(
            "{\"a\":-0.5,\"b\":1e3,\"c\":2.5E-2,\"d\":-1.25e+10,\"e\":0.0,\"f\":8.1,\"g\":-4,\"h\":42}",
        )
        .unwrap();
        assert_eq!(parsed.get("a"), Some(&Json::F64(-0.5)));
        assert_eq!(parsed.get("b"), Some(&Json::F64(1000.0)));
        assert_eq!(parsed.get("c"), Some(&Json::F64(0.025)));
        assert_eq!(parsed.get("d"), Some(&Json::F64(-12_500_000_000.0)));
        assert_eq!(parsed.get("e"), Some(&Json::F64(0.0)));
        assert_eq!(parsed.get("f"), Some(&Json::F64(8.1)));
        // Integers stay integers, exactly.
        assert_eq!(parsed.get("g"), Some(&Json::I64(-4)));
        assert_eq!(parsed.get("h"), Some(&Json::U64(42)));
        // A parsed float renders sanely and re-parses to itself.
        let reparsed = parse_json(&parsed.render_compact()).unwrap();
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn parser_refuses_malformed_numbers() {
        for bad in [
            "{\"a\":1e}",    // exponent with no digits
            "{\"a\":1e+}",   // signed exponent with no digits
            "{\"a\":.5}",    // no integer part
            "{\"a\":1.2.3}", // a second fraction point
            "{\"a\":+1}",    // a leading '+' is not JSON
            "{\"a\":1.}",    // fraction with no digits
            "{\"a\":-}",     // a lone minus
            "{\"a\":01}",    // a leading zero
            "{\"a\":1e999}", // overflows f64: out of range, not inf
            "{\"a\":--1}",   // a double minus
        ] {
            assert!(parse_json(bad).is_err(), "must refuse: {bad}");
        }
    }

    #[test]
    fn refusal_malformed_number_in_manifest_line() {
        // End-to-end fail-closed: a malformed number in the
        // selected manifest line is CUE_MANIFEST_MALFORMED and
        // nothing is emitted.
        let w = world("badnum", &[]);
        let line = manifest_line(&w.game_dir, &[]).replace("\"seconds\":7", "\"seconds\":1e");
        assert!(line.contains("\"seconds\":1e"), "fixture line: {line}");
        fs::write(&w.config.cue_manifest_path, format!("{line}\n")).unwrap();
        let err = emit_cue(&w.config, &by_line(1), &engine_fixture(), EMITTED).unwrap_err();
        assert_eq!(err.code, "CUE_MANIFEST_MALFORMED");
        assert!(!w.config.cue_spool_dir.exists());
        fs::remove_dir_all(&w.root).ok();
    }
}
