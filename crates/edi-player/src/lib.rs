//! edi-player: clean-room estate funscript player.
//!
//! Parser + validator for `.funscript` documents, a deterministic playback
//! engine (position at media time `t` under linear interpolation), a
//! multi-axis merge over a file set, and a command-stream emitter driving
//! an abstract [`Sink`]. See SPEC.md in the programme record for the
//! provenance of every rule (census / public format / estate decision).
//!
//! Estate doctrine: haptics output goes behind the [`Sink`] trait only.
//! The estate's ache system is NOT integrated here; this crate ships a
//! recording sink and a CLI.

pub mod json;

use std::collections::BTreeMap;
use std::fmt;

/// One scripted action: at media time `at_ms`, be at position `pos` (0..=100).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Action {
    pub at_ms: i64,
    pub pos: i64,
}

/// A validated .funscript document (single axis).
#[derive(Debug, Clone, PartialEq)]
pub struct Funscript {
    pub version: Option<String>,
    pub inverted: bool,
    /// Carried as metadata only; never rescales positions (SPEC.md §2).
    pub range: Option<i64>,
    pub actions: Vec<Action>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Json(String),
    MissingActions,
    BadAction(String),
    UnsortedActions { index: usize },
    DuplicateTimestamp { at_ms: i64 },
    NegativeTimestamp { at_ms: i64 },
    PositionOutOfRange { at_ms: i64, pos: i64 },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Json(m) => write!(f, "invalid JSON: {m}"),
            ParseError::MissingActions => write!(f, "missing \"actions\" array"),
            ParseError::BadAction(m) => write!(f, "bad action: {m}"),
            ParseError::UnsortedActions { index } => {
                write!(f, "actions not sorted by \"at\" at index {index}")
            }
            ParseError::DuplicateTimestamp { at_ms } => {
                write!(f, "duplicate action timestamp at={at_ms}")
            }
            ParseError::NegativeTimestamp { at_ms } => {
                write!(f, "negative action timestamp at={at_ms}")
            }
            ParseError::PositionOutOfRange { at_ms, pos } => {
                write!(f, "position {pos} out of range 0..=100 at at={at_ms}")
            }
        }
    }
}
impl std::error::Error for ParseError {}

impl Funscript {
    /// Parse and validate a .funscript document. Validation is strict:
    /// unsorted actions and duplicate timestamps are errors, never repaired.
    pub fn parse(text: &str) -> Result<Funscript, ParseError> {
        let root = json::parse(text).map_err(|e| ParseError::Json(e.0))?;
        let version = root
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let inverted = root
            .get("inverted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let range = root.get("range").and_then(|v| v.as_int());
        let raw = root
            .get("actions")
            .and_then(|v| v.as_array())
            .ok_or(ParseError::MissingActions)?;
        let mut actions = Vec::with_capacity(raw.len());
        for item in raw {
            let at_ms = item
                .get("at")
                .and_then(|v| v.as_int())
                .ok_or_else(|| ParseError::BadAction("missing/invalid \"at\"".into()))?;
            let pos = item
                .get("pos")
                .and_then(|v| v.as_int())
                .ok_or_else(|| ParseError::BadAction("missing/invalid \"pos\"".into()))?;
            if at_ms < 0 {
                return Err(ParseError::NegativeTimestamp { at_ms });
            }
            if !(0..=100).contains(&pos) {
                return Err(ParseError::PositionOutOfRange { at_ms, pos });
            }
            actions.push(Action { at_ms, pos });
        }
        for i in 1..actions.len() {
            if actions[i].at_ms == actions[i - 1].at_ms {
                return Err(ParseError::DuplicateTimestamp {
                    at_ms: actions[i].at_ms,
                });
            }
            if actions[i].at_ms < actions[i - 1].at_ms {
                return Err(ParseError::UnsortedActions { index: i });
            }
        }
        Ok(Funscript {
            version,
            inverted,
            range,
            actions,
        })
    }

    fn effective_pos(&self, pos: i64) -> i64 {
        if self.inverted { 100 - pos } else { pos }
    }

    /// Position at media time `t_ms` under linear interpolation.
    /// Holds the first/last position outside the action span.
    /// Returns `None` iff the script has no actions.
    /// Deterministic integer arithmetic; interpolation rounds to nearest,
    /// ties away from zero.
    pub fn position_at(&self, t_ms: i64) -> Option<i64> {
        let first = self.actions.first()?;
        let last = self.actions.last()?;
        if t_ms <= first.at_ms {
            return Some(self.effective_pos(first.pos));
        }
        if t_ms >= last.at_ms {
            return Some(self.effective_pos(last.pos));
        }
        // Binary search for the segment [a, b) containing t_ms.
        let idx = self.actions.partition_point(|a| a.at_ms <= t_ms);
        let a = self.actions[idx - 1];
        let b = self.actions[idx];
        let pa = self.effective_pos(a.pos) as i128;
        let pb = self.effective_pos(b.pos) as i128;
        let dt = (b.at_ms - a.at_ms) as i128;
        let num = (pb - pa) * (t_ms - a.at_ms) as i128;
        // Round to nearest, ties away from zero.
        let delta = if num >= 0 {
            (num + dt / 2) / dt
        } else {
            -((-num + dt / 2) / dt)
        };
        Some((pa + delta) as i64)
    }

    /// Last action time, or 0 for an empty script.
    pub fn duration_ms(&self) -> i64 {
        self.actions.last().map(|a| a.at_ms).unwrap_or(0)
    }
}

/// Axis identifier. Known suffixes map to the community axis codes;
/// an unrecognised suffix is kept verbatim as a named axis (SPEC.md §4).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Axis(pub String);

impl Axis {
    pub fn main() -> Axis {
        Axis("L0".into())
    }
    /// Derive the axis from a funscript file name.
    /// `stem.funscript` -> L0; `stem.<suffix>.funscript` -> mapped/named axis.
    pub fn from_file_name(name: &str) -> Option<(String, Axis)> {
        let base = name.rsplit('/').next().unwrap_or(name);
        let stem = base.strip_suffix(".funscript")?;
        match stem.rsplit_once('.') {
            Some((media_stem, suffix)) if !media_stem.is_empty() => {
                let code = match suffix {
                    "surge" => "L1".to_string(),
                    "sway" => "L2".to_string(),
                    "twist" => "R0".to_string(),
                    "roll" => "R1".to_string(),
                    "pitch" => "R2".to_string(),
                    other => other.to_string(),
                };
                Some((media_stem.to_string(), Axis(code)))
            }
            _ => Some((stem.to_string(), Axis::main())),
        }
    }
}

/// A merged multi-axis script set sharing one media clock.
#[derive(Debug, Clone, Default)]
pub struct ScriptSet {
    pub tracks: BTreeMap<Axis, Funscript>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetError {
    DuplicateAxis(String),
    Parse { file: String, error: ParseError },
}

impl fmt::Display for SetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SetError::DuplicateAxis(a) => write!(f, "duplicate axis {a} in script set"),
            SetError::Parse { file, error } => write!(f, "{file}: {error}"),
        }
    }
}
impl std::error::Error for SetError {}

impl ScriptSet {
    pub fn new() -> ScriptSet {
        ScriptSet::default()
    }
    pub fn add(&mut self, axis: Axis, script: Funscript) -> Result<(), SetError> {
        if self.tracks.contains_key(&axis) {
            return Err(SetError::DuplicateAxis(axis.0.clone()));
        }
        self.tracks.insert(axis, script);
        Ok(())
    }
    /// Build a set from (file name, file text) pairs.
    pub fn from_files<I, S>(files: I) -> Result<ScriptSet, SetError>
    where
        I: IntoIterator<Item = (S, S)>,
        S: AsRef<str>,
    {
        let mut set = ScriptSet::new();
        for (name, text) in files {
            let name = name.as_ref();
            let (_, axis) = Axis::from_file_name(name).ok_or_else(|| SetError::Parse {
                file: name.to_string(),
                error: ParseError::BadAction("not a .funscript file name".into()),
            })?;
            let script = Funscript::parse(text.as_ref()).map_err(|error| SetError::Parse {
                file: name.to_string(),
                error,
            })?;
            set.add(axis, script)?;
        }
        Ok(set)
    }
    /// Position of one axis at `t_ms`; `None` if the axis is absent or empty.
    pub fn position_at(&self, axis: &Axis, t_ms: i64) -> Option<i64> {
        self.tracks.get(axis).and_then(|s| s.position_at(t_ms))
    }
    pub fn duration_ms(&self) -> i64 {
        self.tracks
            .values()
            .map(|s| s.duration_ms())
            .max()
            .unwrap_or(0)
    }
}

/// One emitted device command: at media time `at_ms`, set `axis` to `pos`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub at_ms: i64,
    pub axis: Axis,
    pub pos: i64,
}

/// Abstract haptics output sink. All device output goes through this trait;
/// the estate's ache integration, if any, is a future gated leg.
pub trait Sink {
    fn emit(&mut self, command: &Command);
}

/// A sink that records every command, for gates and hand inspection.
#[derive(Debug, Default)]
pub struct RecordingSink {
    pub commands: Vec<Command>,
}

impl Sink for RecordingSink {
    fn emit(&mut self, command: &Command) {
        self.commands.push(command.clone());
    }
}

/// Walk the media clock at `rate_ms` ticks over `[0, duration]`, emitting a
/// command whenever an axis's position changes (first tick always emits).
/// Deterministic: tick order is (time, axis-code order).
pub fn emit_stream<S: Sink>(set: &ScriptSet, rate_ms: i64, sink: &mut S) {
    assert!(rate_ms > 0, "rate_ms must be positive");
    let duration = set.duration_ms();
    let mut last: BTreeMap<Axis, i64> = BTreeMap::new();
    let tick = |t: i64, sink: &mut S, last: &mut BTreeMap<Axis, i64>| {
        for (axis, track) in &set.tracks {
            if let Some(pos) = track.position_at(t)
                && last.get(axis) != Some(&pos)
            {
                sink.emit(&Command {
                    at_ms: t,
                    axis: axis.clone(),
                    pos,
                });
                last.insert(axis.clone(), pos);
            }
        }
    };
    let mut t = 0i64;
    while t < duration {
        tick(t, sink, &mut last);
        t += rate_ms;
    }
    // Final evaluation exactly at duration (also the only tick when duration == 0).
    tick(duration, sink, &mut last);
}

/// One definitions binding: a display name bound to a funscript file, with
/// any extra CSV columns carried opaquely (SPEC.md §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    pub name: String,
    pub file: String,
    pub extra: Vec<String>,
}

/// Parse a definitions CSV whose leading columns are `Name,File`.
/// The header row is required and its first two fields must be Name,File.
pub fn parse_definitions(csv: &str) -> Result<Vec<Definition>, String> {
    let mut lines = csv.lines();
    let header = lines.next().ok_or("empty definitions file")?;
    let cols: Vec<&str> = header.split(',').map(|c| c.trim()).collect();
    if cols.len() < 2 || cols[0] != "Name" || cols[1] != "File" {
        return Err(format!(
            "definitions header must start with Name,File; got: {header}"
        ));
    }
    let mut out = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<String> = line.split(',').map(|c| c.trim().to_string()).collect();
        if fields.len() < 2 {
            return Err(format!("definitions row has fewer than 2 fields: {line}"));
        }
        out.push(Definition {
            name: fields[0].clone(),
            file: fields[1].clone(),
            extra: fields[2..].to_vec(),
        });
    }
    Ok(out)
}
