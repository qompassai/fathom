//! Deterministic writers for the package files.
//!
//! Emission is a pure function of the model: fixed key order, fixed
//! float formatting, fixed YAML scalar style. The emitter never
//! sanitises, truncates or repairs its input — values that cannot be
//! written losslessly (a `|` in a timeline value, a newline in a
//! one-line field) are refused by name via [`EmitError`]; producers
//! normalise explicitly with [`sanitize_timeline_value`] first.

use crate::model::*;
use std::fmt;

/// Why emission refused its input.
#[derive(Debug, Clone, PartialEq)]
pub enum EmitError {
    /// A value contains a character the target grammar cannot carry.
    IllegalChar {
        /// Field name.
        field: &'static str,
        /// The offending character.
        ch: char,
    },
    /// A value exceeds its length bound.
    TooLong {
        /// Field name.
        field: &'static str,
        /// The bound, in characters.
        limit: usize,
        /// The actual length, in characters.
        actual: usize,
    },
    /// A number is NaN or infinite.
    NonFinite {
        /// Field name.
        field: &'static str,
    },
}

impl fmt::Display for EmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EmitError::IllegalChar { field, ch } => {
                write!(f, "emit: field {field} contains illegal character {ch:?}")
            }
            EmitError::TooLong {
                field,
                limit,
                actual,
            } => write!(
                f,
                "emit: field {field} is {actual} chars, over the {limit} limit"
            ),
            EmitError::NonFinite { field } => {
                write!(f, "emit: field {field} is not finite")
            }
        }
    }
}

impl std::error::Error for EmitError {}

type EmitResult<T> = Result<T, EmitError>;

fn check_finite(field: &'static str, v: f64) -> EmitResult<()> {
    if v.is_finite() {
        Ok(())
    } else {
        Err(EmitError::NonFinite { field })
    }
}

/// Normalise a free-text value for a timeline line: collapse all
/// whitespace runs to single spaces, replace `|` with `/`, trim.
/// Producers call this explicitly; the emitter itself never alters text.
pub fn sanitize_timeline_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_space = true; // trims leading whitespace too
    for c in raw.chars() {
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else if c == '|' {
            out.push('/');
            last_space = false;
        } else {
            out.push(c);
            last_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn check_timeline_value(field: &'static str, v: &str) -> EmitResult<()> {
    if v.chars().count() > MAX_TIMELINE_VALUE_CHARS {
        return Err(EmitError::TooLong {
            field,
            limit: MAX_TIMELINE_VALUE_CHARS,
            actual: v.chars().count(),
        });
    }
    for c in v.chars() {
        if c == '|' || c == '\n' || c == '\r' {
            return Err(EmitError::IllegalChar { field, ch: c });
        }
    }
    Ok(())
}

fn check_one_line(field: &'static str, v: &str, limit: usize) -> EmitResult<()> {
    if v.chars().count() > limit {
        return Err(EmitError::TooLong {
            field,
            limit,
            actual: v.chars().count(),
        });
    }
    for c in v.chars() {
        if c == '\n' || c == '\r' {
            return Err(EmitError::IllegalChar { field, ch: c });
        }
    }
    Ok(())
}

/// A YAML scalar: plain when the text is unambiguous, double-quoted
/// otherwise. Deterministic; the parser (serde_yaml) reads both forms.
fn yaml_scalar(s: &str) -> String {
    let plain_ok = !s.is_empty()
        && s == s.trim()
        && !s.contains(|c: char| {
            matches!(
                c,
                ':' | '#'
                    | '"'
                    | '\''
                    | '\\'
                    | '<'
                    | '>'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | ','
                    | '\n'
                    | '\r'
                    | '\t'
                    | '|'
                    | '&'
                    | '*'
                    | '!'
                    | '%'
                    | '@'
                    | '`'
            )
        })
        && !s.contains(": ")
        && !matches!(
            s.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "~"
        )
        && s.parse::<f64>().is_err()
        && !s.starts_with(['-', '?', '.', '&', '*', '!', '|', '>', '%', '@', '`']);
    if plain_ok {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn front_matter(yaml_body: &str, body: &str) -> String {
    format!("---\n{yaml_body}---\n\n{}\n", body.trim_end())
}

/// The full text of `VIDEO.md` for a card and overview body.
pub fn emit_card(card: &Card, body: &str) -> EmitResult<String> {
    check_one_line("description", &card.description, MAX_DESCRIPTION_CHARS)?;
    check_one_line("name", &card.name, 64)?;
    check_finite("source.duration", card.source.duration_s)?;
    check_finite("source.fps", card.source.fps)?;
    check_finite("confidence", card.confidence)?;
    let mut y = String::new();
    y.push_str(&format!("{FORMAT_ID}: {FORMAT_VERSION}\n"));
    y.push_str(&format!("name: {}\n", yaml_scalar(&card.name)));
    y.push_str(&format!(
        "description: {}\n",
        yaml_scalar(&card.description)
    ));
    y.push_str("source:\n");
    y.push_str(&format!("  file: {}\n", yaml_scalar(&card.source.file)));
    if let Some(h) = &card.source.sha256 {
        y.push_str(&format!("  sha256: {}\n", yaml_scalar(h)));
    }
    y.push_str(&format!("  duration: {}\n", fmt_s3(card.source.duration_s)));
    y.push_str(&format!(
        "  size: {}x{}\n",
        card.source.width, card.source.height
    ));
    y.push_str(&format!("  fps: {}\n", fmt_prob(card.source.fps)));
    y.push_str(&format!("  aspect: {}\n", yaml_scalar(&card.source.aspect)));
    y.push_str(&format!("shots: {}\n", card.shots));
    if let Some(n) = card.scenes {
        y.push_str(&format!("scenes: {n}\n"));
    }
    if let Some(t) = &card.transcript {
        y.push_str("tracks:\n");
        y.push_str(&format!("  transcript: {}\n", yaml_scalar(t)));
    }
    y.push_str(&format!("lang: {}\n", yaml_scalar(&card.lang)));
    y.push_str("made_mix:\n");
    for e in &card.made_mix {
        check_finite("made_mix.ratio", e.ratio)?;
        y.push_str(&format!("  {}: {}\n", e.label.id(), fmt_prob(e.ratio)));
    }
    y.push_str(&format!("confidence: {}\n", fmt_prob(card.confidence)));
    if card.readers.is_empty() {
        y.push_str("readers: []\n");
    } else {
        y.push_str("readers:\n");
        for r in &card.readers {
            y.push_str(&format!("  - {}\n", r.id()));
        }
    }
    y.push_str(&format!("open_questions: {}\n", card.open_questions));
    y.push_str("generator:\n");
    y.push_str(&format!("  name: {}\n", yaml_scalar(&card.generator.name)));
    y.push_str(&format!(
        "  version: {}\n",
        yaml_scalar(&card.generator.version)
    ));
    Ok(front_matter(&y, body))
}

/// One timeline line (no trailing newline).
pub fn emit_timeline_line(shot: &TimelineShot) -> EmitResult<String> {
    check_finite("start", shot.start_s)?;
    check_finite("end", shot.end_s)?;
    let mut parts: Vec<String> = vec![format!(
        "#{:02} {:.1}-{:.1}",
        shot.index, shot.start_s, shot.end_s
    )];
    if let Some(v) = &shot.story {
        check_timeline_value("story", v)?;
        parts.push(format!("story {v}"));
    }
    if let Some(v) = &shot.seen {
        check_timeline_value("seen", v)?;
        parts.push(format!("seen {v}"));
    }
    if let Some(v) = &shot.act {
        check_timeline_value("act", v)?;
        parts.push(format!("act {v}"));
    }
    check_timeline_value("camera", &shot.camera)?;
    parts.push(format!("camera {}", shot.camera));
    if let Some(t) = &shot.transition {
        let mut v = t.kind.id().to_string();
        if let Some(d) = t.duration_s {
            check_finite("transition.duration", d)?;
            if d >= 0.1 {
                v.push_str(&format!(" {d:.1}s"));
            }
        }
        parts.push(format!("transition {v}"));
    }
    if !shot.overlays.is_empty() {
        let v = shot.overlays.join(", ");
        check_timeline_value("overlay", &v)?;
        parts.push(format!("overlay {v}"));
    }
    let mut made = format!("{} {}%", shot.made.label.id(), shot.made.confidence_pct);
    if let Some((label, pct)) = &shot.made.runner_up {
        made.push_str(&format!(" · runner-up {} {}%", label.id(), pct));
    }
    parts.push(format!("made~ {made}"));
    if let Some(v) = &shot.material {
        check_timeline_value("material", v)?;
        parts.push(format!("material~ {v}"));
    }
    if let Some(v) = &shot.remake {
        check_timeline_value("remake", v)?;
        parts.push(format!("remake {v}"));
    }
    if !shot.flags.is_empty() {
        let ids: Vec<&str> = shot.flags.iter().map(|f| f.id()).collect();
        parts.push(format!("flag {}", ids.join(",")));
    }
    Ok(parts.join(" | "))
}

const TIMELINE_LEGEND: &str = "One shot per line: `#<n> start-end (s) | key value | ...`. A key ending in `~` is inferred; keys without it are visible on screen or measured directly.\n`story` job in the story and the point - `seen` what is on screen - `act` acting (emotion, strength, face) - `camera` camera move - `transition` transition in - `overlay` overlays - `made~` how it was made (inferred) - `material~` where the material came from (inferred) - `remake` remake route - `flag` needs a second look\nFull detail for a shot is in `video/shots/<n>.md` (e.g. `video/shots/07.md`).";

/// The full text of `video/timeline.md`.
pub fn emit_timeline(shots: &[TimelineShot], tokens: u64) -> EmitResult<String> {
    let mut lines = Vec::with_capacity(shots.len());
    for s in shots {
        lines.push(emit_timeline_line(s)?);
    }
    let body = format!(
        "# Timeline\n\n{TIMELINE_LEGEND}\n\n```{FORMAT_ID}-timeline\n{}\n```",
        lines.join("\n")
    );
    let yaml = format!(
        "{FORMAT_ID}: {FORMAT_VERSION}\npart: timeline\nshots: {}\ntokens: {tokens}\n",
        shots.len()
    );
    Ok(front_matter(&yaml, &body))
}

/// The full text of `video/scenes.md`.
pub fn emit_scenes(scenes: &[SceneSpan], tokens: u64) -> EmitResult<String> {
    let mut lines = Vec::with_capacity(scenes.len());
    for s in scenes {
        check_finite("scene.start", s.start_s)?;
        check_finite("scene.end", s.end_s)?;
        let mut line = format!(
            "#S{:02} {:.3}-{:.3} | shots {}-{}",
            s.n, s.start_s, s.end_s, s.first_shot, s.last_shot
        );
        if let Some(story) = &s.story {
            check_timeline_value("scene.story", story)?;
            line.push_str(&format!(" | story {story}"));
        }
        lines.push(line);
    }
    let body = format!(
        "# Scenes\n\nFor a long video, read this first, then open the shots you need.\n\n```{FORMAT_ID}-scenes\n{}\n```",
        lines.join("\n")
    );
    let yaml = format!(
        "{FORMAT_ID}: {FORMAT_VERSION}\npart: scenes\nscenes: {}\ntokens: {tokens}\n",
        scenes.len()
    );
    Ok(front_matter(&yaml, &body))
}

fn fmt_seq_f64(vals: &[f64]) -> EmitResult<String> {
    let mut parts = Vec::with_capacity(vals.len());
    for v in vals {
        check_finite("number", *v)?;
        parts.push(fmt_s3(*v));
    }
    Ok(format!("[{}]", parts.join(", ")))
}

/// The full text of one `video/shots/<NN>.md` file.
pub fn emit_shot(shot: &ShotDetail) -> EmitResult<String> {
    check_finite("start", shot.start_s)?;
    check_finite("end", shot.end_s)?;
    check_finite("inferred.confidence", shot.inferred.confidence)?;
    check_one_line("verdict", &shot.verdict, MAX_TIMELINE_VALUE_CHARS)?;
    let mut y = String::new();
    y.push_str(&format!("{FORMAT_ID}: {FORMAT_VERSION}\n"));
    y.push_str("part: shot\n");
    y.push_str(&format!("shot: {}\n", shot.index));
    y.push_str(&format!(
        "time: {}\n",
        fmt_seq_f64(&[shot.start_s, shot.end_s])?
    ));
    y.push_str(&format!("camera: {}\n", yaml_scalar(&shot.camera)));
    if shot.overlays.is_empty() {
        y.push_str("overlays: []\n");
    } else {
        y.push_str("overlays:\n");
        for o in &shot.overlays {
            y.push_str(&format!("  - {}\n", yaml_scalar(o)));
        }
    }
    y.push_str("inferred:\n");
    y.push_str(&format!("  made: {}\n", shot.inferred.label.id()));
    y.push_str(&format!("  p: {}\n", fmt_prob(shot.inferred.confidence)));
    if !shot.inferred.alternatives.is_empty() {
        y.push_str("  alternatives:\n");
        for (label, p) in &shot.inferred.alternatives {
            check_finite("inferred.alternatives", *p)?;
            y.push_str(&format!("    {}: {}\n", label.id(), fmt_prob(*p)));
        }
    }
    y.push_str(&format!(
        "  decided_by: {}\n",
        shot.inferred.decided_by.id()
    ));
    y.push_str(&format!("  real_material: {}\n", shot.real_material));
    if !shot.ai_edits.is_empty() {
        y.push_str("ai_edits:\n");
        for e in &shot.ai_edits {
            y.push_str(&format!("  - {}\n", e.id()));
        }
    }
    // flags in canonical order: uncertain, disputed, low_confidence
    let mut flags: Vec<&str> = Vec::new();
    if shot.inferred.uncertain {
        flags.push("uncertain");
    }
    if shot.inferred.disputed {
        flags.push("disputed");
    }
    if shot.inferred.low_confidence() {
        flags.push("low_confidence");
    }
    if flags.is_empty() {
        y.push_str("flags: []\n");
    } else {
        y.push_str("flags:\n");
        for fl in flags {
            y.push_str(&format!("  - {fl}\n"));
        }
    }
    if let Some(scene) = shot.scene {
        y.push_str(&format!("scene: {scene}\n"));
    }
    if !shot.beats.is_empty() {
        y.push_str("beats:\n");
        for b in &shot.beats {
            check_finite("beats.time", b.at_s)?;
            y.push_str(&format!(
                "  - time: {}\n    what: {}\n",
                fmt_seq_f64(&[b.at_s, b.at_s])?,
                yaml_scalar(&b.what)
            ));
        }
    }
    if !shot.layers.is_empty() {
        y.push_str("layers:\n");
        for l in &shot.layers {
            y.push_str(&format!("  - id: {}\n", yaml_scalar(&l.id)));
            y.push_str(&format!("    role: {}\n", yaml_scalar(&l.role)));
            y.push_str(&format!("    region: {}\n", fmt_seq_f64(&l.region)?));
            if let Some(seen) = &l.seen {
                y.push_str(&format!("    seen: {}\n", yaml_scalar(seen)));
            }
        }
    }
    if let Some(t) = &shot.transition_in {
        y.push_str("transition_in:\n");
        y.push_str(&format!("  type: {}\n", t.kind.id()));
        if let Some((a, b)) = t.span {
            y.push_str(&format!("  time: {}\n", fmt_seq_f64(&[a, b])?));
        }
        if let Some(d) = &t.direction {
            y.push_str(&format!("  direction: {}\n", yaml_scalar(d)));
        }
        if let Some(v) = &t.via {
            y.push_str(&format!("  via: {}\n", yaml_scalar(v)));
        }
        if let Some(m) = &t.mode {
            y.push_str(&format!("  mode: {}\n", yaml_scalar(m)));
        }
    }
    if !shot.keyframes.is_empty() {
        y.push_str("keyframes:\n");
        for (t, role) in &shot.keyframes {
            check_finite("keyframes.time", *t)?;
            y.push_str(&format!("  - [{}, {}]\n", fmt_s3(*t), role.id()));
        }
    }
    let mut frame_lines: Vec<String> = Vec::new();
    if let Some(v) = &shot.frames.sheet {
        frame_lines.push(format!("  sheet: {}", yaml_scalar(v)));
    }
    if let Some(v) = &shot.frames.first {
        frame_lines.push(format!("  first: {}", yaml_scalar(v)));
    }
    if let Some(v) = &shot.frames.last {
        frame_lines.push(format!("  last: {}", yaml_scalar(v)));
    }
    if frame_lines.is_empty() {
        y.push_str("frames: {}\n");
    } else {
        y.push_str("frames:\n");
        for l in frame_lines {
            y.push_str(&l);
            y.push('\n');
        }
    }
    y.push_str(&format!("tokens: {}\n", shot.tokens));
    let heading = format!(
        "# Shot {:02} · {:.1}–{:.1}s · {}",
        shot.index, shot.start_s, shot.end_s, shot.verdict
    );
    let body = if shot.body.is_empty() {
        heading
    } else {
        format!("{heading}\n\n{}", shot.body)
    };
    Ok(front_matter(&y, &body))
}

/// The file name of a shot detail file (`07.md`, `100.md`).
pub fn shot_file_name(index: u32) -> String {
    format!("{index:02}.md")
}
