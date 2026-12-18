//! fathom-videomd — the estate VIDEO.md shot-breakdown format.
//!
//! A VIDEO.md package is the front end of the estate's reference
//! pipeline: video is reference only, and every consumer (the
//! animation-grammar atlas, reference-frame intake, per-clip event
//! mining) needs the same structured facts about a reference clip —
//! where the shots are, what each shot shows, and how each shot was
//! made (filmed, generated, or coded) with a confidence and a named
//! decider. This crate is that format: a data model, a deterministic
//! emitter, a strict reader, a validator with named errors, and the
//! deterministic provenance classifier.
//!
//! The format is adapted clean-room from rea-video's VIDEO.md
//! (Apache-2.0, JuneYaooo/rea-video; the format's upstream spec lives
//! with the videomd project). No upstream code is used. `FORMAT.md`
//! in this crate is the estate profile definition.
//!
//! Consumer interface (for the grammar atlas and event mining):
//! - [`read_package`] / [`write_package`] move whole packages.
//! - [`Package::timeline`] is the spine: shot bounds, transitions,
//!   overlays, and the lossy per-shot provenance summary.
//! - [`ShotDetail`] carries the full classification plus the event
//!   material event mining consumes: `beats`, `keyframes` (time +
//!   role), `transition_in` spans and composite `layers`.
//! - [`Package::summary_json`] renders card + per-shot facts as JSON
//!   for consumers that do not read markdown.
//! - [`classify::classify_shot`] turns measured per-shot signals into
//!   a classification; it is a pure function and owns no I/O.

pub mod classify;
pub mod emit;
pub mod model;
pub mod parse;
pub mod validate;

pub use emit::EmitError;
pub use model::*;
pub use parse::ParseError;
pub use validate::{ValidationError, ValidationKind};

use std::fmt;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Everything that can go wrong reading, writing or validating a
/// package.
#[derive(Debug)]
pub enum Error {
    /// Filesystem failure, with the path that failed.
    Io {
        /// The path being read or written.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A file exceeds its size bound; refused, never truncated.
    TooLarge {
        /// The path.
        path: PathBuf,
        /// The bound in bytes.
        limit: usize,
    },
    /// A file does not parse.
    Parse(ParseError),
    /// Emission refused its input.
    Emit(EmitError),
    /// Validation found problems (the full list).
    Validation(Vec<ValidationError>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { path, source } => write!(f, "io: {}: {source}", path.display()),
            Error::TooLarge { path, limit } => {
                write!(f, "io: {} exceeds the {limit}-byte bound", path.display())
            }
            Error::Parse(e) => write!(f, "{e}"),
            Error::Emit(e) => write!(f, "{e}"),
            Error::Validation(errs) => {
                write!(f, "validate: {} problem(s):", errs.len())?;
                for e in errs.iter().take(8) {
                    write!(f, " {e};")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            Error::Parse(e) => Some(e),
            Error::Emit(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ParseError> for Error {
    fn from(e: ParseError) -> Self {
        Error::Parse(e)
    }
}

impl From<EmitError> for Error {
    fn from(e: EmitError) -> Self {
        Error::Emit(e)
    }
}

/// Read one package file with a hard size bound.
fn read_bounded(path: &Path, limit: usize) -> Result<String, Error> {
    let file = fs::File::open(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut buf = Vec::new();
    let n = file
        .take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if n > limit {
        return Err(Error::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    String::from_utf8(buf).map_err(|_| {
        Error::Parse(ParseError::BadValue {
            path: path.display().to_string(),
            expected: "UTF-8 text",
            found: "invalid UTF-8".to_string(),
        })
    })
}

fn write_file(path: &Path, text: &str) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| Error::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(path, text).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Read a whole package from a directory (`VIDEO.md`,
/// `video/timeline.md`, optional `video/scenes.md`, and one
/// `video/shots/<NN>.md` per shot). Parsing is strict; validation is
/// separate ([`validate::validate_package`]) so a caller can inspect
/// a non-conforming package before deciding what to do with it.
pub fn read_package(dir: &Path) -> Result<Package, Error> {
    let card_text = read_bounded(&dir.join("VIDEO.md"), MAX_CARD_BYTES)?;
    let (card, body) = parse::parse_card(&card_text)?;
    let map = parse::parse_map(&body)?;
    let timeline_text = read_bounded(&dir.join("video/timeline.md"), MAX_TIMELINE_BYTES)?;
    let (timeline, timeline_tokens) = parse::parse_timeline(&timeline_text)?;
    if timeline.len() > MAX_SHOTS {
        return Err(Error::Parse(ParseError::BadValue {
            path: "timeline".to_string(),
            expected: "at most the shot bound",
            found: format!("{} shots", timeline.len()),
        }));
    }
    let scenes_path = dir.join("video/scenes.md");
    let (scenes, scenes_tokens) = if scenes_path.is_file() {
        let text = read_bounded(&scenes_path, MAX_TIMELINE_BYTES)?;
        parse::parse_scenes(&text)?
    } else {
        (Vec::new(), 0)
    };
    let mut shots = Vec::with_capacity(timeline.len());
    for t in &timeline {
        let path = dir.join("video/shots").join(emit::shot_file_name(t.index));
        let text = read_bounded(&path, MAX_SHOT_BYTES)?;
        shots.push(parse::parse_shot(&text)?);
    }
    Ok(Package {
        card,
        body,
        map,
        timeline,
        timeline_tokens,
        scenes,
        scenes_tokens,
        shots,
    })
}

/// Write a whole package to a directory, creating directories as
/// needed. Files are emitted deterministically; re-writing a package
/// that was just read produces byte-identical files.
pub fn write_package(dir: &Path, pkg: &Package) -> Result<(), Error> {
    write_file(
        &dir.join("VIDEO.md"),
        &emit::emit_card(&pkg.card, &pkg.body)?,
    )?;
    write_file(
        &dir.join("video/timeline.md"),
        &emit::emit_timeline(&pkg.timeline, pkg.timeline_tokens)?,
    )?;
    if !pkg.scenes.is_empty() {
        write_file(
            &dir.join("video/scenes.md"),
            &emit::emit_scenes(&pkg.scenes, pkg.scenes_tokens)?,
        )?;
    }
    for shot in &pkg.shots {
        let path = dir
            .join("video/shots")
            .join(emit::shot_file_name(shot.index));
        write_file(&path, &emit::emit_shot(shot)?)?;
    }
    Ok(())
}

/// Read a package and validate it; any validation problem is an
/// error carrying the full named list.
pub fn read_package_validated(dir: &Path) -> Result<Package, Error> {
    let pkg = read_package(dir)?;
    let mut present = vec!["VIDEO.md".to_string(), "video/timeline.md".to_string()];
    if !pkg.scenes.is_empty() {
        present.push("video/scenes.md".to_string());
    }
    for s in &pkg.shots {
        present.push(format!("video/shots/{}", emit::shot_file_name(s.index)));
    }
    let errs = validate::validate_package(&pkg, &present);
    if errs.is_empty() {
        Ok(pkg)
    } else {
        Err(Error::Validation(errs))
    }
}

impl Package {
    /// The consumer summary as JSON: the card facts plus one entry per
    /// shot (bounds, headline class, fine label, confidence, decider,
    /// review flags, beats and keyframes). This is the interface the
    /// grammar atlas and event mining read when they do not want
    /// markdown.
    pub fn summary_json(&self) -> serde_json::Value {
        let shots: Vec<serde_json::Value> = self
            .timeline
            .iter()
            .map(|t| {
                let detail = self.shot(t.index);
                serde_json::json!({
                    "index": t.index,
                    "start_s": t.start_s,
                    "end_s": t.end_s,
                    "camera": t.camera,
                    "transition_in": t.transition.as_ref().map(|tr| tr.kind.id()),
                    "overlays": t.overlays,
                    "provenance": {
                        "label": t.made.label.id(),
                        "class": t.made.label.class().id(),
                        "confidence_pct": t.made.confidence_pct,
                        "runner_up": t.made.runner_up.as_ref().map(|(l, p)| {
                            serde_json::json!({"label": l.id(), "confidence_pct": p})
                        }),
                    },
                    "detail": detail.map(|d| {
                        serde_json::json!({
                            "decided_by": d.inferred.decided_by.id(),
                            "confidence": d.inferred.confidence,
                            "needs_review": d.inferred.needs_review(),
                            "real_material": d.real_material,
                            "ai_edits": d.ai_edits.iter().map(|e| e.id()).collect::<Vec<_>>(),
                            "beats": d.beats.iter().map(|b| {
                                serde_json::json!({"at_s": b.at_s, "what": b.what})
                            }).collect::<Vec<_>>(),
                            "keyframes": d.keyframes.iter().map(|(t, r)| {
                                serde_json::json!({"at_s": t, "role": r.id()})
                            }).collect::<Vec<_>>(),
                        })
                    }),
                })
            })
            .collect();
        serde_json::json!({
            "format": FORMAT_ID,
            "version": FORMAT_VERSION,
            "name": self.card.name,
            "description": self.card.description,
            "source": {
                "file": self.card.source.file,
                "sha256": self.card.source.sha256,
                "duration_s": self.card.source.duration_s,
                "size": format!("{}x{}", self.card.source.width, self.card.source.height),
                "fps": self.card.source.fps,
                "aspect": self.card.source.aspect,
            },
            "made_mix": self.card.made_mix.iter().map(|e| {
                serde_json::json!({"label": e.label.id(), "class": e.label.class().id(), "ratio": e.ratio})
            }).collect::<Vec<_>>(),
            "confidence": self.card.confidence,
            "shots": shots,
        })
    }
}
