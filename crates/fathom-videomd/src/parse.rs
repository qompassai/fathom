//! Readers for the package files.
//!
//! Front matter is parsed with serde_yaml into a generic value, then
//! walked field by field: every failure is a named [`ParseError`] with
//! the field path, unknown keys are refused, and no value is ever
//! defaulted silently. Text bodies below the front matter are carried
//! verbatim (the card body) or reduced to their fenced data blocks
//! (timeline, scenes).

use crate::model::*;
use serde_yaml::{Mapping, Value};
use std::fmt;

/// Why parsing refused its input.
#[derive(Debug, Clone, PartialEq)]
pub enum ParseError {
    /// The file does not start with a `---` front-matter block.
    MissingFrontMatter,
    /// The YAML front matter is malformed.
    BadYaml {
        /// The parser's message (bounded).
        message: String,
    },
    /// A required field is absent.
    MissingField {
        /// Dotted field path.
        path: String,
    },
    /// A field holds a value of the wrong type or shape.
    BadValue {
        /// Dotted field path.
        path: String,
        /// What was expected.
        expected: &'static str,
        /// What was found (bounded rendering).
        found: String,
    },
    /// A field the profile does not define.
    UnknownField {
        /// Dotted field path.
        path: String,
    },
    /// The `videomd` format id or version does not match this profile.
    BadFormat {
        /// What was found.
        found: String,
    },
    /// A fenced data block is missing from a body that requires one.
    MissingBlock {
        /// The fence info string expected.
        fence: String,
    },
    /// A timeline or scenes line does not match the line grammar.
    BadLine {
        /// 1-based line number within the block.
        line: usize,
        /// Why it failed.
        reason: String,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::MissingFrontMatter => write!(f, "parse: missing front matter"),
            ParseError::BadYaml { message } => write!(f, "parse: bad YAML: {message}"),
            ParseError::MissingField { path } => write!(f, "parse: missing field {path}"),
            ParseError::BadValue {
                path,
                expected,
                found,
            } => write!(f, "parse: field {path}: expected {expected}, found {found}"),
            ParseError::UnknownField { path } => write!(f, "parse: unknown field {path}"),
            ParseError::BadFormat { found } => {
                write!(f, "parse: not a {FORMAT_ID}/{FORMAT_VERSION} file: {found}")
            }
            ParseError::MissingBlock { fence } => {
                write!(f, "parse: missing ```{fence} block")
            }
            ParseError::BadLine { line, reason } => {
                write!(f, "parse: line {line}: {reason}")
            }
        }
    }
}

impl std::error::Error for ParseError {}

type ParseResult<T> = Result<T, ParseError>;

fn found_of(v: &Value) -> String {
    let s = match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => format!("bool {b}"),
        Value::Number(n) => format!("number {n}"),
        Value::String(s) => format!("string {:?}", truncate(s, 40)),
        Value::Sequence(seq) => format!("sequence of {}", seq.len()),
        Value::Mapping(m) => format!("mapping of {}", m.len()),
        Value::Tagged(t) => format!("tagged {:?}", t.tag),
    };
    truncate(&s, 80)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('~');
        out
    }
}

/// Split a file into its front-matter YAML value and the body below it.
pub fn split_front_matter(text: &str) -> ParseResult<(Value, String)> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rest = text
        .strip_prefix("---\n")
        .ok_or(ParseError::MissingFrontMatter)?;
    let end = rest.find("\n---\n").ok_or(ParseError::MissingFrontMatter)?;
    let yaml_text = &rest[..end];
    let body = rest[end + 5..].trim_start_matches('\n').to_string();
    let value: Value = serde_yaml::from_str(yaml_text).map_err(|e| ParseError::BadYaml {
        message: truncate(&e.to_string(), 120),
    })?;
    Ok((value, body))
}

fn as_mapping<'a>(v: &'a Value, path: &str) -> ParseResult<&'a Mapping> {
    v.as_mapping().ok_or_else(|| ParseError::BadValue {
        path: path.to_string(),
        expected: "a mapping",
        found: found_of(v),
    })
}

fn get<'a>(m: &'a Mapping, key: &str) -> Option<&'a Value> {
    m.get(Value::String(key.to_string()))
}

fn req<'a>(m: &'a Mapping, key: &str, path: &str) -> ParseResult<&'a Value> {
    get(m, key).ok_or_else(|| ParseError::MissingField {
        path: format!("{path}{key}"),
    })
}

fn check_known(m: &Mapping, known: &[&str], path: &str) -> ParseResult<()> {
    for k in m.keys() {
        let ks = k.as_str().unwrap_or("");
        if !known.contains(&ks) {
            return Err(ParseError::UnknownField {
                path: format!("{path}{ks}"),
            });
        }
    }
    Ok(())
}

fn req_str(m: &Mapping, key: &str, path: &str) -> ParseResult<String> {
    let v = req(m, key, path)?;
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| ParseError::BadValue {
            path: format!("{path}{key}"),
            expected: "a string",
            found: found_of(v),
        })
}

fn opt_str(m: &Mapping, key: &str, path: &str) -> ParseResult<Option<String>> {
    match get(m, key) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| ParseError::BadValue {
                path: format!("{path}{key}"),
                expected: "a string",
                found: found_of(v),
            }),
    }
}

fn req_f64(m: &Mapping, key: &str, path: &str) -> ParseResult<f64> {
    let v = req(m, key, path)?;
    v.as_f64().ok_or_else(|| ParseError::BadValue {
        path: format!("{path}{key}"),
        expected: "a number",
        found: found_of(v),
    })
}

fn req_u64(m: &Mapping, key: &str, path: &str) -> ParseResult<u64> {
    let v = req(m, key, path)?;
    v.as_u64().ok_or_else(|| ParseError::BadValue {
        path: format!("{path}{key}"),
        expected: "a non-negative integer",
        found: found_of(v),
    })
}

fn req_u32(m: &Mapping, key: &str, path: &str) -> ParseResult<u32> {
    let n = req_u64(m, key, path)?;
    u32::try_from(n).map_err(|_| ParseError::BadValue {
        path: format!("{path}{key}"),
        expected: "an integer that fits u32",
        found: format!("number {n}"),
    })
}

fn req_bool(m: &Mapping, key: &str, path: &str) -> ParseResult<bool> {
    let v = req(m, key, path)?;
    v.as_bool().ok_or_else(|| ParseError::BadValue {
        path: format!("{path}{key}"),
        expected: "a boolean",
        found: found_of(v),
    })
}

fn req_seq<'a>(m: &'a Mapping, key: &str, path: &str) -> ParseResult<&'a Vec<Value>> {
    let v = req(m, key, path)?;
    v.as_sequence().ok_or_else(|| ParseError::BadValue {
        path: format!("{path}{key}"),
        expected: "a sequence",
        found: found_of(v),
    })
}

fn opt_seq<'a>(m: &'a Mapping, key: &str, path: &str) -> ParseResult<Option<&'a Vec<Value>>> {
    match get(m, key) {
        None => Ok(None),
        Some(v) => v
            .as_sequence()
            .map(Some)
            .ok_or_else(|| ParseError::BadValue {
                path: format!("{path}{key}"),
                expected: "a sequence",
                found: found_of(v),
            }),
    }
}

fn str_of(v: &Value, path: &str) -> ParseResult<String> {
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| ParseError::BadValue {
            path: path.to_string(),
            expected: "a string",
            found: found_of(v),
        })
}

fn f64_of(v: &Value, path: &str) -> ParseResult<f64> {
    v.as_f64().ok_or_else(|| ParseError::BadValue {
        path: path.to_string(),
        expected: "a number",
        found: found_of(v),
    })
}

fn check_format(m: &Mapping) -> ParseResult<()> {
    let id = req(m, FORMAT_ID, "")?;
    match id.as_u64() {
        Some(v) if v == FORMAT_VERSION => Ok(()),
        _ => Err(ParseError::BadFormat {
            found: format!("{FORMAT_ID}: {}", found_of(id)),
        }),
    }
}

fn provenance_of(v: &Value, path: &str) -> ParseResult<Provenance> {
    let s = str_of(v, path)?;
    Provenance::from_id(&s).ok_or_else(|| ParseError::BadValue {
        path: path.to_string(),
        expected: "a provenance label id",
        found: format!("string {s:?}"),
    })
}

fn decided_by_of(v: &Value, path: &str) -> ParseResult<DecidedBy> {
    let s = str_of(v, path)?;
    DecidedBy::from_id(&s).ok_or_else(|| ParseError::BadValue {
        path: path.to_string(),
        expected: "tools | model | agent | human",
        found: format!("string {s:?}"),
    })
}

/// Parse the card (front matter) and body of a `VIDEO.md` text.
pub fn parse_card(text: &str) -> ParseResult<(Card, String)> {
    let (value, body) = split_front_matter(text)?;
    let m = as_mapping(&value, "")?;
    check_format(m)?;
    check_known(
        m,
        &[
            FORMAT_ID,
            "name",
            "description",
            "source",
            "shots",
            "scenes",
            "tracks",
            "lang",
            "made_mix",
            "confidence",
            "readers",
            "open_questions",
            "generator",
        ],
        "",
    )?;
    let src_v = req(m, "source", "")?;
    let src = as_mapping(src_v, "source")?;
    check_known(
        src,
        &["file", "sha256", "duration", "size", "fps", "aspect"],
        "source.",
    )?;
    let size = req_str(src, "size", "source.")?;
    let (width, height) = parse_size(&size)?;
    let source = SourceInfo {
        file: req_str(src, "file", "source.")?,
        sha256: opt_str(src, "sha256", "source.")?,
        duration_s: req_f64(src, "duration", "source.")?,
        width,
        height,
        fps: req_f64(src, "fps", "source.")?,
        aspect: req_str(src, "aspect", "source.")?,
    };
    let transcript = match get(m, "tracks") {
        None => None,
        Some(tv) => {
            let tm = as_mapping(tv, "tracks")?;
            check_known(tm, &["transcript"], "tracks.")?;
            opt_str(tm, "transcript", "tracks.")?
        }
    };
    let mix_v = req(m, "made_mix", "")?;
    let mix_m = as_mapping(mix_v, "made_mix")?;
    let mut made_mix = Vec::with_capacity(mix_m.len());
    for (k, v) in mix_m.iter() {
        let ks = k.as_str().ok_or_else(|| ParseError::BadValue {
            path: "made_mix".to_string(),
            expected: "string keys",
            found: found_of(k),
        })?;
        let label = Provenance::from_id(ks).ok_or_else(|| ParseError::BadValue {
            path: format!("made_mix.{ks}"),
            expected: "a provenance label id",
            found: format!("string {ks:?}"),
        })?;
        made_mix.push(MixEntry {
            label,
            ratio: f64_of(v, &format!("made_mix.{ks}"))?,
        });
    }
    let mut readers = Vec::new();
    for v in req_seq(m, "readers", "")? {
        readers.push(decided_by_of(v, "readers")?);
    }
    let gen_v = req(m, "generator", "")?;
    let genm = as_mapping(gen_v, "generator")?;
    check_known(genm, &["name", "version"], "generator.")?;
    let card = Card {
        name: req_str(m, "name", "")?,
        description: req_str(m, "description", "")?,
        source,
        shots: req_u32(m, "shots", "")?,
        scenes: match get(m, "scenes") {
            None => None,
            Some(_) => Some(req_u32(m, "scenes", "")?),
        },
        transcript,
        lang: req_str(m, "lang", "")?,
        made_mix,
        confidence: req_f64(m, "confidence", "")?,
        readers,
        open_questions: req_u32(m, "open_questions", "")?,
        generator: Generator {
            name: req_str(genm, "name", "generator.")?,
            version: req_str(genm, "version", "generator.")?,
        },
    };
    Ok((card, body))
}

fn parse_size(s: &str) -> ParseResult<(u32, u32)> {
    let bad = || ParseError::BadValue {
        path: "source.size".to_string(),
        expected: "\"<width>x<height>\"",
        found: format!("string {s:?}"),
    };
    let (w, h) = s.split_once('x').ok_or_else(bad)?;
    Ok((w.parse().map_err(|_| bad())?, h.parse().map_err(|_| bad())?))
}

/// Parse the map entries out of a `VIDEO.md` body. A body without a
/// map block yields an empty map (validation decides if that is a
/// defect for the package at hand).
pub fn parse_map(body: &str) -> ParseResult<Vec<MapEntry>> {
    let fence = format!("{FORMAT_ID}-map");
    let Some(block) = fenced_block(body, &fence) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (i, raw) in block.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let bad = |reason: &str| ParseError::BadLine {
            line: i + 1,
            reason: reason.to_string(),
        };
        let mut parts = line.splitn(3, " | ");
        let path = parts.next().ok_or_else(|| bad("missing path"))?.to_string();
        let tok = parts.next().ok_or_else(|| bad("missing token count"))?;
        let rest = parts.next().ok_or_else(|| bad("missing title"))?;
        let tokens = if tok == "-" {
            None
        } else {
            Some(
                tok.parse::<u64>()
                    .map_err(|_| bad("token count is not an integer"))?,
            )
        };
        let (title, when) = match rest.split_once(" · ") {
            Some((t, w)) => (t.to_string(), w.to_string()),
            None => (rest.to_string(), String::new()),
        };
        out.push(MapEntry {
            path,
            tokens,
            title,
            when,
        });
    }
    Ok(out)
}

/// The contents of the first fenced block with the given info string.
fn fenced_block(body: &str, fence: &str) -> Option<String> {
    let open = format!("```{fence}");
    let start = body.find(&open)? + open.len();
    let rest = &body[start..];
    let end = rest.find("\n```")?;
    Some(rest[..end].trim_matches('\n').to_string())
}

/// Parse `video/timeline.md`: the shots and the recorded token count.
pub fn parse_timeline(text: &str) -> ParseResult<(Vec<TimelineShot>, u64)> {
    let (value, body) = split_front_matter(text)?;
    let m = as_mapping(&value, "")?;
    check_format(m)?;
    check_known(m, &[FORMAT_ID, "part", "shots", "tokens"], "")?;
    let part = req_str(m, "part", "")?;
    if part != "timeline" {
        return Err(ParseError::BadValue {
            path: "part".to_string(),
            expected: "\"timeline\"",
            found: format!("string {part:?}"),
        });
    }
    let tokens = req_u64(m, "tokens", "")?;
    let fence = format!("{FORMAT_ID}-timeline");
    let block = fenced_block(&body, &fence).ok_or(ParseError::MissingBlock { fence })?;
    let mut shots = Vec::new();
    for (i, raw) in block.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        shots.push(
            parse_timeline_line(line).map_err(|reason| ParseError::BadLine {
                line: i + 1,
                reason,
            })?,
        );
        if shots.len() > MAX_SHOTS {
            return Err(ParseError::BadLine {
                line: i + 1,
                reason: format!("more than {MAX_SHOTS} shots"),
            });
        }
    }
    Ok((shots, tokens))
}

fn parse_timeline_line(line: &str) -> Result<TimelineShot, String> {
    let segments: Vec<&str> = line.split(" | ").collect();
    let head = segments.first().copied().unwrap_or("");
    let (index, start_s, end_s) = parse_shot_head(head)?;
    let mut shot = TimelineShot {
        index,
        start_s,
        end_s,
        story: None,
        seen: None,
        act: None,
        camera: String::new(),
        transition: None,
        overlays: Vec::new(),
        made: MadeSummary {
            label: Provenance::LiveAction,
            confidence_pct: 0,
            runner_up: None,
        },
        material: None,
        remake: None,
        flags: Vec::new(),
    };
    let mut saw_camera = false;
    let mut saw_made = false;
    for seg in &segments[1..] {
        let (key, value) = seg
            .split_once(' ')
            .ok_or_else(|| format!("segment {seg:?} has no value"))?;
        match key {
            "story" => shot.story = Some(value.to_string()),
            "seen" => shot.seen = Some(value.to_string()),
            "act" => shot.act = Some(value.to_string()),
            "camera" => {
                shot.camera = value.to_string();
                saw_camera = true;
            }
            "transition" => shot.transition = Some(parse_transition_mark(value)?),
            "overlay" => {
                shot.overlays = value.split(", ").map(str::to_string).collect();
            }
            "made~" => {
                shot.made = parse_made(value)?;
                saw_made = true;
            }
            "material~" => shot.material = Some(value.to_string()),
            "remake" => shot.remake = Some(value.to_string()),
            "flag" => {
                for f in value.split(',') {
                    shot.flags.push(
                        TimelineFlag::from_id(f).ok_or_else(|| format!("unknown flag id {f:?}"))?,
                    );
                }
            }
            other => return Err(format!("unknown timeline key {other:?}")),
        }
    }
    if !saw_camera {
        return Err("missing camera key".to_string());
    }
    if !saw_made {
        return Err("missing made~ key".to_string());
    }
    Ok(shot)
}

fn parse_shot_head(head: &str) -> Result<(u32, f64, f64), String> {
    // `#07 12.3-15.8`
    let bad = || format!("bad shot head {head:?}");
    let head = head.strip_prefix('#').ok_or_else(bad)?;
    let (idx, span) = head.split_once(' ').ok_or_else(bad)?;
    let index: u32 = idx.parse().map_err(|_| bad())?;
    let (a, b) = span.split_once('-').ok_or_else(bad)?;
    let start_s: f64 = a.parse().map_err(|_| bad())?;
    let end_s: f64 = b.parse().map_err(|_| bad())?;
    Ok((index, start_s, end_s))
}

fn parse_transition_mark(value: &str) -> Result<TransitionMark, String> {
    let (kind_id, dur) = match value.split_once(' ') {
        Some((k, d)) => (k, Some(d)),
        None => (value, None),
    };
    let kind = TransitionKind::from_id(kind_id)
        .ok_or_else(|| format!("unknown transition id {kind_id:?}"))?;
    let duration_s = match dur {
        None => None,
        Some(d) => {
            let d = d
                .strip_suffix('s')
                .ok_or_else(|| format!("bad transition duration {d:?}"))?;
            Some(
                d.parse::<f64>()
                    .map_err(|_| format!("bad transition duration {d:?}"))?,
            )
        }
    };
    Ok(TransitionMark { kind, duration_s })
}

fn parse_pct(s: &str) -> Result<u8, String> {
    let s = s
        .strip_suffix('%')
        .ok_or_else(|| format!("bad percent {s:?}"))?;
    s.parse::<u8>().map_err(|_| format!("bad percent {s:?}"))
}

fn parse_made(value: &str) -> Result<MadeSummary, String> {
    // `<label> <pct>%` optionally ` · runner-up <label> <pct>%`
    let (main, runner) = match value.split_once(" · runner-up ") {
        Some((a, b)) => (a, Some(b)),
        None => (value, None),
    };
    let (label_id, pct) = main
        .split_once(' ')
        .ok_or_else(|| format!("bad made~ value {value:?}"))?;
    let label = Provenance::from_id(label_id)
        .ok_or_else(|| format!("unknown provenance label {label_id:?}"))?;
    let runner_up = match runner {
        None => None,
        Some(r) => {
            let (l, p) = r
                .split_once(' ')
                .ok_or_else(|| format!("bad runner-up {r:?}"))?;
            let label =
                Provenance::from_id(l).ok_or_else(|| format!("unknown provenance label {l:?}"))?;
            Some((label, parse_pct(p)?))
        }
    };
    Ok(MadeSummary {
        label,
        confidence_pct: parse_pct(pct)?,
        runner_up,
    })
}

/// Parse `video/scenes.md`: the scene spans and the token count.
pub fn parse_scenes(text: &str) -> ParseResult<(Vec<SceneSpan>, u64)> {
    let (value, body) = split_front_matter(text)?;
    let m = as_mapping(&value, "")?;
    check_format(m)?;
    check_known(m, &[FORMAT_ID, "part", "scenes", "tokens"], "")?;
    let part = req_str(m, "part", "")?;
    if part != "scenes" {
        return Err(ParseError::BadValue {
            path: "part".to_string(),
            expected: "\"scenes\"",
            found: format!("string {part:?}"),
        });
    }
    let tokens = req_u64(m, "tokens", "")?;
    let fence = format!("{FORMAT_ID}-scenes");
    let block = fenced_block(&body, &fence).ok_or(ParseError::MissingBlock { fence })?;
    let mut scenes = Vec::new();
    for (i, raw) in block.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        scenes.push(
            parse_scene_line(line).map_err(|reason| ParseError::BadLine {
                line: i + 1,
                reason,
            })?,
        );
    }
    Ok((scenes, tokens))
}

fn parse_scene_line(line: &str) -> Result<SceneSpan, String> {
    // `#S01 0.000-30.500 | shots 1-5 | story ...`
    let bad = || format!("bad scene line {line:?}");
    let segments: Vec<&str> = line.split(" | ").collect();
    if segments.len() < 2 {
        return Err(bad());
    }
    let head = segments[0].strip_prefix("#S").ok_or_else(bad)?;
    let (n_s, span) = head.split_once(' ').ok_or_else(bad)?;
    let n: u32 = n_s.parse().map_err(|_| bad())?;
    let (a, b) = span.split_once('-').ok_or_else(bad)?;
    let start_s: f64 = a.parse().map_err(|_| bad())?;
    let end_s: f64 = b.parse().map_err(|_| bad())?;
    let shots = segments[1].strip_prefix("shots ").ok_or_else(bad)?;
    let (fa, fb) = shots.split_once('-').ok_or_else(bad)?;
    let first_shot: u32 = fa.parse().map_err(|_| bad())?;
    let last_shot: u32 = fb.parse().map_err(|_| bad())?;
    let mut story = None;
    for seg in &segments[2..] {
        match seg.strip_prefix("story ") {
            Some(v) => story = Some(v.to_string()),
            None => return Err(format!("unknown scene segment {seg:?}")),
        }
    }
    Ok(SceneSpan {
        n,
        start_s,
        end_s,
        first_shot,
        last_shot,
        story,
    })
}

/// Parse one `video/shots/<NN>.md` file.
pub fn parse_shot(text: &str) -> ParseResult<ShotDetail> {
    let (value, body) = split_front_matter(text)?;
    let m = as_mapping(&value, "")?;
    check_format(m)?;
    check_known(
        m,
        &[
            FORMAT_ID,
            "part",
            "shot",
            "time",
            "camera",
            "overlays",
            "inferred",
            "ai_edits",
            "flags",
            "scene",
            "beats",
            "layers",
            "transition_in",
            "keyframes",
            "frames",
            "tokens",
        ],
        "",
    )?;
    let part = req_str(m, "part", "")?;
    if part != "shot" {
        return Err(ParseError::BadValue {
            path: "part".to_string(),
            expected: "\"shot\"",
            found: format!("string {part:?}"),
        });
    }
    let index = req_u32(m, "shot", "")?;
    let time = req_seq(m, "time", "")?;
    if time.len() != 2 {
        return Err(ParseError::BadValue {
            path: "time".to_string(),
            expected: "a [start, end] pair",
            found: format!("sequence of {}", time.len()),
        });
    }
    let start_s = f64_of(&time[0], "time[0]")?;
    let end_s = f64_of(&time[1], "time[1]")?;
    let mut overlays = Vec::new();
    for v in req_seq(m, "overlays", "")? {
        overlays.push(str_of(v, "overlays")?);
    }
    let inf_v = req(m, "inferred", "")?;
    let inf = as_mapping(inf_v, "inferred")?;
    check_known(
        inf,
        &["made", "p", "alternatives", "decided_by", "real_material"],
        "inferred.",
    )?;
    let label = provenance_of(req(inf, "made", "inferred.")?, "inferred.made")?;
    let mut alternatives = Vec::new();
    if let Some(av) = get(inf, "alternatives") {
        let am = as_mapping(av, "inferred.alternatives")?;
        for (k, v) in am.iter() {
            let ks = k.as_str().ok_or_else(|| ParseError::BadValue {
                path: "inferred.alternatives".to_string(),
                expected: "string keys",
                found: found_of(k),
            })?;
            let l = Provenance::from_id(ks).ok_or_else(|| ParseError::BadValue {
                path: format!("inferred.alternatives.{ks}"),
                expected: "a provenance label id",
                found: format!("string {ks:?}"),
            })?;
            alternatives.push((l, f64_of(v, &format!("inferred.alternatives.{ks}"))?));
        }
    }
    let mut uncertain = false;
    let mut disputed = false;
    for v in req_seq(m, "flags", "")? {
        match str_of(v, "flags")?.as_str() {
            "uncertain" => uncertain = true,
            "disputed" => disputed = true,
            // Derived, never stored: accepted on read, recomputed on write.
            "low_confidence" => {}
            other => {
                return Err(ParseError::BadValue {
                    path: "flags".to_string(),
                    expected: "uncertain | disputed | low_confidence",
                    found: format!("string {other:?}"),
                });
            }
        }
    }
    let inferred = Classification {
        label,
        confidence: req_f64(inf, "p", "inferred.")?,
        alternatives,
        decided_by: decided_by_of(req(inf, "decided_by", "inferred.")?, "inferred.decided_by")?,
        uncertain,
        disputed,
    };
    let real_material = req_bool(inf, "real_material", "inferred.")?;
    let mut ai_edits = Vec::new();
    if let Some(seq) = opt_seq(m, "ai_edits", "")? {
        for v in seq {
            let s = str_of(v, "ai_edits")?;
            ai_edits.push(AiEdit::from_id(&s).ok_or_else(|| ParseError::BadValue {
                path: "ai_edits".to_string(),
                expected: "an AI edit id",
                found: format!("string {s:?}"),
            })?);
        }
    }
    let scene = match get(m, "scene") {
        None => None,
        Some(_) => Some(req_u32(m, "scene", "")?),
    };
    let mut beats = Vec::new();
    if let Some(seq) = opt_seq(m, "beats", "")? {
        for v in seq {
            let bm = as_mapping(v, "beats")?;
            check_known(bm, &["time", "what"], "beats.")?;
            let t = req_seq(bm, "time", "beats.")?;
            if t.len() != 2 {
                return Err(ParseError::BadValue {
                    path: "beats.time".to_string(),
                    expected: "a [start, end] pair",
                    found: format!("sequence of {}", t.len()),
                });
            }
            beats.push(Beat {
                at_s: f64_of(&t[0], "beats.time[0]")?,
                what: req_str(bm, "what", "beats.")?,
            });
        }
    }
    let mut layers = Vec::new();
    if let Some(seq) = opt_seq(m, "layers", "")? {
        for v in seq {
            let lm = as_mapping(v, "layers")?;
            check_known(lm, &["id", "role", "region", "seen"], "layers.")?;
            let region_v = req_seq(lm, "region", "layers.")?;
            if region_v.len() != 4 {
                return Err(ParseError::BadValue {
                    path: "layers.region".to_string(),
                    expected: "a [x, y, w, h] quadruple",
                    found: format!("sequence of {}", region_v.len()),
                });
            }
            let mut region = [0.0; 4];
            for (i, rv) in region_v.iter().enumerate() {
                region[i] = f64_of(rv, "layers.region")?;
            }
            layers.push(Layer {
                id: req_str(lm, "id", "layers.")?,
                role: req_str(lm, "role", "layers.")?,
                region,
                seen: opt_str(lm, "seen", "layers.")?,
            });
        }
    }
    let transition_in = match get(m, "transition_in") {
        None => None,
        Some(tv) => {
            let tm = as_mapping(tv, "transition_in")?;
            check_known(
                tm,
                &["type", "time", "direction", "via", "mode"],
                "transition_in.",
            )?;
            let kind_s = req_str(tm, "type", "transition_in.")?;
            let kind = TransitionKind::from_id(&kind_s).ok_or_else(|| ParseError::BadValue {
                path: "transition_in.type".to_string(),
                expected: "a transition id",
                found: format!("string {kind_s:?}"),
            })?;
            let span = match opt_seq(tm, "time", "transition_in.")? {
                None => None,
                Some(t) => {
                    if t.len() != 2 {
                        return Err(ParseError::BadValue {
                            path: "transition_in.time".to_string(),
                            expected: "a [start, end] pair",
                            found: format!("sequence of {}", t.len()),
                        });
                    }
                    Some((
                        f64_of(&t[0], "transition_in.time[0]")?,
                        f64_of(&t[1], "transition_in.time[1]")?,
                    ))
                }
            };
            Some(TransitionIn {
                kind,
                span,
                direction: opt_str(tm, "direction", "transition_in.")?,
                via: opt_str(tm, "via", "transition_in.")?,
                mode: opt_str(tm, "mode", "transition_in.")?,
            })
        }
    };
    let mut keyframes = Vec::new();
    if let Some(seq) = opt_seq(m, "keyframes", "")? {
        for v in seq {
            let pair = v.as_sequence().ok_or_else(|| ParseError::BadValue {
                path: "keyframes".to_string(),
                expected: "a [time, role] pair",
                found: found_of(v),
            })?;
            if pair.len() != 2 {
                return Err(ParseError::BadValue {
                    path: "keyframes".to_string(),
                    expected: "a [time, role] pair",
                    found: format!("sequence of {}", pair.len()),
                });
            }
            let t = f64_of(&pair[0], "keyframes[0]")?;
            let role_s = str_of(&pair[1], "keyframes[1]")?;
            let role = KeyframeRole::from_id(&role_s).ok_or_else(|| ParseError::BadValue {
                path: "keyframes".to_string(),
                expected: "a keyframe role id",
                found: format!("string {role_s:?}"),
            })?;
            keyframes.push((t, role));
        }
    }
    let mut frames = Frames::default();
    if let Some(fv) = get(m, "frames") {
        let fm = as_mapping(fv, "frames")?;
        check_known(fm, &["sheet", "first", "last"], "frames.")?;
        frames = Frames {
            sheet: opt_str(fm, "sheet", "frames.")?,
            first: opt_str(fm, "first", "frames.")?,
            last: opt_str(fm, "last", "frames.")?,
        };
    }
    let tokens = req_u64(m, "tokens", "")?;
    let (verdict, shot_body) = parse_shot_body(&body, index, start_s, end_s)?;
    Ok(ShotDetail {
        index,
        start_s,
        end_s,
        camera: req_str(m, "camera", "")?,
        overlays,
        inferred,
        real_material,
        ai_edits,
        scene,
        beats,
        layers,
        transition_in,
        keyframes,
        frames,
        verdict,
        body: shot_body,
        tokens,
    })
}

fn parse_shot_body(
    body: &str,
    index: u32,
    start_s: f64,
    end_s: f64,
) -> ParseResult<(String, String)> {
    let mut lines = body.lines();
    let heading = lines.next().unwrap_or("");
    let prefix = format!("# Shot {index:02} · ");
    let rest = heading
        .strip_prefix(&prefix)
        .ok_or_else(|| ParseError::BadValue {
            path: "body".to_string(),
            expected: "a \"# Shot <n> · <a>–<b>s · <verdict>\" heading",
            found: format!("string {:?}", truncate(heading, 60)),
        })?;
    // rest is `<a>–<b>s · <verdict>`; the times are checked by validation,
    // here we only split off the verdict.
    let _ = (start_s, end_s);
    let verdict = rest
        .split_once(" · ")
        .map(|(_, v)| v.to_string())
        .ok_or_else(|| ParseError::BadValue {
            path: "body".to_string(),
            expected: "a verdict after the time span",
            found: format!("string {:?}", truncate(rest, 60)),
        })?;
    let remainder: Vec<&str> = lines.collect();
    let shot_body = remainder.join("\n").trim_matches('\n').to_string();
    Ok((verdict, shot_body))
}
