//! Unreal Engine Bink Audio bulk header census
//! (TOOLING-GAP-253-1).
//!
//! UE5 games that cook their SoundWaves with the Bink
//! Audio codec store the compressed stream as bulk data
//! (a `.ubulk` file, or an IoStore type-2 chunk holding
//! one). `census_audio_tree` reads none of it — the bulk
//! is not a WAV/Ogg/MP3/M4A/FLAC header — and generic
//! probers reject it outright (the #253 lane confirmed
//! ffprobe "Invalid data found when processing input"
//! on a real chunk), so Bink sound packages censused as
//! packages with no duration, channels, or sample rate.
//! This rung reads the bulk's own headers only: segment
//! headers, frame-size tables, and frame/subframe size
//! headers. Nothing is decoded and nothing is played;
//! the estate's audio-silence rule is structural here,
//! not a setting.
//!
//! Layout (derived from the #253 holding's corpus of
//! 4,223 SEEK-headed bulk files, UE 5.6; the walk below
//! lands exactly on EOF for every one of them, and the
//! frame counts cross-check against the paired
//! SoundWave assets' own duration fields on the 3,561
//! files whose package headers expose a scannable
//! rate/duration pair):
//!
//! - A stream is one or more segments. Each segment:
//!   a 17-byte header `"SEEK"`, a u32 seek-window word
//!   (low 31 bits: window size in samples; top bit set
//!   on some continuation segments), a 3-byte segment
//!   offset field (zero in the first segment), a u32
//!   frame count, and two reserved zero bytes; then a
//!   frame-size table of `count - 1` u16 entries closed
//!   by a `0x9999` sentinel; then the table's frames;
//!   then one tail frame the table does not list.
//! - A frame is one subframe per channel (Bink Audio
//!   is mono or stereo). A subframe is a u16 size word
//!   plus `size + 2` bytes; a table frame's entry is
//!   the sum of its subframes' `size + 4` totals. The
//!   segment's tail frame is written in a short form
//!   (subframe totals of `size + 2`); a stereo tail may
//!   split its subframes around a `0x9999` word. A
//!   stream may end with a `0xFFFF` marker before the
//!   final frame, whose subframes then carry the long
//!   (`size + 4`) totals.
//! - The seek window is 491,520 samples per channel
//!   count (491,520 mono / 983,040 stereo in the
//!   corpus), i.e. 256 x 1,920 x channels: a Bink frame
//!   decodes 1,920 samples per channel. Duration is
//!   therefore a sample range — the stream's final
//!   frame may be partial — and the bulk header does
//!   NOT carry a sample rate: seconds are reported
//!   only at a caller-supplied rate, labelled as such.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{
    ARCHIVE_TARGET_BYTES_MAX, AUDIO_ANALYZE_BYTES_MAX, AUDIO_FILES_MAX, GAME_WALK_DEPTH_MAX,
    GAME_WALK_FILES_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

/// Candidate extensions for a directory walk: raw Bink
/// bulk as shipped (`.ubulk`), standalone Bink Audio
/// (`.binka` / `.ueba`), and IoStore extracted chunks.
const BINK_EXTENSIONS: [&str; 4] = ["binka", "chunk", "ubulk", "ueba"];

const SEGMENT_HEADER_BYTES: usize = 17;
const TABLE_SENTINEL: u16 = 0x9999;
const SEGMENT_SPLIT_WORD: u16 = 0x9999;
/// Samples decoded per Bink frame, per channel
/// (corpus-pinned; see the module doc).
const SAMPLES_PER_FRAME: u64 = 1_920;
/// Seek window per channel: 256 x SAMPLES_PER_FRAME.
const WINDOW_PER_CHANNEL: u32 = 491_520;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u24_at(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 3)?;
    Some(u32::from(slice[0]) | (u32::from(slice[1]) << 8) | (u32::from(slice[2]) << 16))
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// Header facts for one Bink bulk stream; every field
/// the headers do not honestly give stays None.
#[derive(Default)]
pub(crate) struct BinkFacts {
    /// Channel count from the first frame's subframe
    /// decomposition (1 or 2 in the corpus).
    pub(crate) channels: Option<u32>,
    /// Duration bounds in samples per channel: the
    /// final frame may be partial, so the true total
    /// lies in `(frames - 1) * 1920 ..= frames * 1920`.
    /// Set only when the walk completed.
    pub(crate) duration_samples_min: Option<u64>,
    pub(crate) duration_samples_max: Option<u64>,
    /// Total frames across all segments (table frames
    /// plus one tail frame per segment).
    pub(crate) frames: u64,
    /// Frame-size table extremes across all segments.
    pub(crate) frame_size_max: Option<u32>,
    pub(crate) frame_size_min: Option<u32>,
    /// Parse notes: anything the headers did not let
    /// the walk verify, in the order met.
    pub(crate) limitations: Vec<String>,
    /// Segments walked to completion.
    pub(crate) segments: u64,
    /// First segment's seek window, in samples.
    pub(crate) seek_window_samples: Option<u32>,
    /// True when the stream ends with the `0xFFFF`
    /// marker before its final frame.
    pub(crate) terminated: bool,
    /// True when the walk accounted for every byte:
    /// every segment header, table, frame and tail
    /// resolved, ending exactly at EOF.
    pub(crate) walk_complete: bool,
}

/// Decompose one frame at `at` whose table entry is
/// `entry` bytes: subframes of `size + overhead` each
/// must consume the entry exactly. Returns the
/// subframe count.
fn decompose_frame(bytes: &[u8], at: usize, entry: u32, overhead: u32) -> Option<u32> {
    let mut remaining = entry;
    let mut cursor = at;
    let mut count = 0u32;
    while remaining > 0 {
        let size = u32::from(u16_at(bytes, cursor)?);
        let total = size + overhead;
        if total < overhead || total > remaining {
            return None;
        }
        remaining -= total;
        cursor += total as usize;
        count += 1;
    }
    Some(count)
}

/// Measure one tail frame at `at`: `channels`
/// subframes of `size + overhead` each. Returns the
/// offset just past the frame.
fn tail_frame_end(bytes: &[u8], at: usize, channels: u32, overhead: u32) -> Option<usize> {
    let mut cursor = at;
    for _ in 0..channels {
        let size = u32::from(u16_at(bytes, cursor)?);
        cursor += (size + overhead) as usize;
    }
    Some(cursor)
}

/// Measure the stereo split tail at `at`: first
/// subframe (short form), a `0x9999` split word, then
/// the remaining subframes (short form).
fn split_tail_end(bytes: &[u8], at: usize, channels: u32) -> Option<usize> {
    if channels < 2 {
        return None;
    }
    let first = u32::from(u16_at(bytes, at)?);
    let split_at = at + (first + 2) as usize;
    if u16_at(bytes, split_at)? != SEGMENT_SPLIT_WORD {
        return None;
    }
    tail_frame_end(bytes, split_at + 2, channels - 1, 2)
}

/// Parse one Bink bulk stream from its bytes. A stream
/// that does not start with a segment header yields
/// default facts (the caller reports it as not Bink
/// bulk); a stream that starts as Bink but breaks
/// mid-walk keeps the facts verified up to the break
/// and names the break in `limitations`.
pub(crate) fn bink_facts(bytes: &[u8]) -> BinkFacts {
    let mut facts = BinkFacts::default();
    if !bytes.starts_with(b"SEEK") {
        return facts;
    }
    let mut pos = 0usize;
    loop {
        // Segment header.
        if bytes.get(pos..pos + 4) != Some(b"SEEK".as_slice()) {
            facts.limitations.push(format!(
                "segment {}: no SEEK magic at offset {pos}",
                facts.segments + 1
            ));
            break;
        }
        if pos + SEGMENT_HEADER_BYTES > bytes.len() {
            facts.limitations.push(format!(
                "segment {}: truncated segment header at offset {pos}",
                facts.segments + 1
            ));
            break;
        }
        let window_word = u32_at(bytes, pos + 4).unwrap_or(0);
        let window = window_word & 0x7FFF_FFFF;
        let offset_field = u24_at(bytes, pos + 8).unwrap_or(0);
        let count = u32_at(bytes, pos + 11).unwrap_or(0);
        if facts.segments == 0 {
            facts.seek_window_samples = Some(window);
            if offset_field != 0 {
                facts.limitations.push(format!(
                    "first segment offset field is {offset_field}, expected 0"
                ));
            }
        }
        if count == 0 {
            facts.limitations.push(format!(
                "segment {}: frame count is zero",
                facts.segments + 1
            ));
            break;
        }
        // Frame-size table: count - 1 entries plus the
        // sentinel.
        let table_at = pos + SEGMENT_HEADER_BYTES;
        let Some(table_end) = table_at.checked_add(2 * count as usize) else {
            facts.limitations.push(format!(
                "segment {}: frame count {count} overflows the table size",
                facts.segments + 1
            ));
            break;
        };
        if table_end > bytes.len() {
            facts.limitations.push(format!(
                "segment {}: frame-size table of {count} entries runs past EOF",
                facts.segments + 1
            ));
            break;
        }
        if u16_at(bytes, table_end - 2) != Some(TABLE_SENTINEL) {
            facts.limitations.push(format!(
                "segment {}: frame-size table is not closed by the 0x9999 sentinel",
                facts.segments + 1
            ));
            break;
        }
        let entries: Vec<u32> = (0..count as usize - 1)
            .map(|index| u32::from(u16_at(bytes, table_at + 2 * index).unwrap_or(0)))
            .collect();
        // Frames: decompose each against its entry.
        let frames_at = table_end;
        let mut cursor = frames_at;
        let mut segment_ok = true;
        for (index, entry) in entries.iter().enumerate() {
            match decompose_frame(bytes, cursor, *entry, 4) {
                Some(subframes) => {
                    if let Some(channels) = facts.channels {
                        if subframes != channels {
                            facts.limitations.push(format!(
                                "segment {} frame {}: decomposes into {subframes} subframes, expected {channels}",
                                facts.segments + 1,
                                index + 1
                            ));
                            segment_ok = false;
                            break;
                        }
                    } else if (1..=2).contains(&subframes) {
                        facts.channels = Some(subframes);
                    } else {
                        facts.limitations.push(format!(
                            "segment {} frame {}: decomposes into {subframes} subframes, outside the Bink mono/stereo range",
                            facts.segments + 1,
                            index + 1
                        ));
                        segment_ok = false;
                        break;
                    }
                }
                None => {
                    facts.limitations.push(format!(
                        "segment {} frame {}: subframe sizes do not consume its {}-byte table entry",
                        facts.segments + 1,
                        index + 1,
                        entry
                    ));
                    segment_ok = false;
                    break;
                }
            }
            let entry = *entry;
            facts.frame_size_min = Some(facts.frame_size_min.map_or(entry, |min| min.min(entry)));
            facts.frame_size_max = Some(facts.frame_size_max.map_or(entry, |max| max.max(entry)));
            cursor += entry as usize;
        }
        if !segment_ok {
            break;
        }
        let frames_end = cursor;
        let Some(channels) = facts.channels else {
            facts
                .limitations
                .push("no frame decomposed, so the channel count is unknown".into());
            break;
        };
        let lands = |end: usize| -> bool {
            end == bytes.len() || bytes.get(end..end + 4) == Some(b"SEEK".as_slice())
        };
        // Tail frame: collect every form that lands
        // exactly on EOF or on the next segment's
        // header — the terminated forms (0xFFFF marker
        // plus a long-form frame: a single flush
        // subframe, or one subframe per channel), the
        // short form, and the stereo split form. The
        // tail counts only when the forms that land
        // agree on one end offset; disagreement is
        // reported, not guessed.
        let mut landed: Vec<usize> = Vec::new();
        let mut landed_terminated = false;
        if bytes.get(frames_end..frames_end + 2) == Some([0xFF, 0xFF].as_slice()) {
            for end in [
                tail_frame_end(bytes, frames_end + 2, 1, 4),
                tail_frame_end(bytes, frames_end + 2, channels, 4),
            ]
            .into_iter()
            .flatten()
            {
                if lands(end) {
                    landed.push(end);
                    if end == bytes.len() {
                        landed_terminated = true;
                    }
                }
            }
        }
        if let Some(end) = tail_frame_end(bytes, frames_end, channels, 2)
            && lands(end)
        {
            landed.push(end);
        }
        if let Some(end) = split_tail_end(bytes, frames_end, channels)
            && lands(end)
        {
            landed.push(end);
        }
        landed.sort_unstable();
        landed.dedup();
        let mut next: Option<usize> = None;
        let mut terminated = false;
        match landed.as_slice() {
            [end] => {
                next = Some(*end);
                terminated = landed_terminated;
            }
            [] => {}
            _ => {
                facts.limitations.push(format!(
                    "segment {}: tail frame at offset {frames_end} is ambiguous — {} forms land on different offsets",
                    facts.segments + 1,
                    landed.len()
                ));
            }
        }
        let Some(end) = next else {
            facts.limitations.push(format!(
                "segment {}: tail frame at offset {frames_end} does not resolve to EOF or a next segment",
                facts.segments + 1
            ));
            break;
        };
        facts.segments += 1;
        facts.frames += u64::from(count);
        if terminated {
            facts.terminated = true;
        }
        if end == bytes.len() {
            facts.walk_complete = true;
            break;
        }
        pos = end;
    }
    // Cross-checks and duration, only on a full walk.
    if facts.walk_complete {
        if let (Some(window), Some(channels)) = (facts.seek_window_samples, facts.channels)
            && window != WINDOW_PER_CHANNEL * channels
        {
            facts.limitations.push(format!(
                "seek window {window} does not match {WINDOW_PER_CHANNEL} x {channels} channels"
            ));
        }
        if facts.frames > 0 {
            facts.duration_samples_max = Some(facts.frames * SAMPLES_PER_FRAME);
            facts.duration_samples_min = Some((facts.frames - 1) * SAMPLES_PER_FRAME);
        }
    }
    facts
}

/// Census one candidate file into a manifest row.
fn census_file(path: &Path, relative: &Path, sample_rate_hz: Option<u32>) -> Result<Value> {
    let file_len = std::fs::metadata(path)
        .map_err(|error| mismatch(format!("cannot stat Bink candidate: {error}")))?
        .len();
    let mut row = json!({
        "bytes": file_len,
        "channels": null,
        "codec": null,
        "duration_basis": null,
        "duration_samples_max": null,
        "duration_samples_min": null,
        "duration_seconds_max": null,
        "duration_seconds_min": null,
        "frame_size_max": null,
        "frame_size_min": null,
        "frames": null,
        "limitations": [],
        "path": relative.display().to_string(),
        "sample_rate": null,
        "seek_window_samples": null,
        "segments": null,
        "status": "not_bink_bulk",
        "terminated": null,
        "walk_complete": null,
    });
    if file_len > AUDIO_ANALYZE_BYTES_MAX {
        row["status"] = json!("too_large");
        row["limitations"] = json!([format!(
            "file exceeds the {}-byte analyze bound; not read",
            AUDIO_ANALYZE_BYTES_MAX
        )]);
        return Ok(row);
    }
    let mut bytes = Vec::with_capacity(file_len as usize);
    File::open(path)
        .map_err(|error| mismatch(format!("cannot open Bink candidate: {error}")))?
        .read_to_end(&mut bytes)
        .map_err(|error| mismatch(format!("cannot read Bink candidate: {error}")))?;
    if !bytes.starts_with(b"SEEK") {
        return Ok(row);
    }
    let facts = bink_facts(&bytes);
    row["channels"] = json!(facts.channels);
    row["codec"] = json!("bink_audio");
    row["duration_samples_max"] = json!(facts.duration_samples_max);
    row["duration_samples_min"] = json!(facts.duration_samples_min);
    if let (Some(rate), Some(min), Some(max)) = (
        sample_rate_hz,
        facts.duration_samples_min,
        facts.duration_samples_max,
    ) {
        row["duration_basis"] = json!("frame_count_at_supplied_rate");
        row["duration_seconds_max"] = json!(round3(max as f64 / f64::from(rate)));
        row["duration_seconds_min"] = json!(round3(min as f64 / f64::from(rate)));
        row["sample_rate"] = json!(rate);
    }
    row["frame_size_max"] = json!(facts.frame_size_max);
    row["frame_size_min"] = json!(facts.frame_size_min);
    row["frames"] = json!(facts.frames);
    row["limitations"] = json!(facts.limitations);
    row["seek_window_samples"] = json!(facts.seek_window_samples);
    row["segments"] = json!(facts.segments);
    row["status"] = json!(if facts.walk_complete {
        "parsed"
    } else {
        "incomplete"
    });
    row["terminated"] = json!(facts.terminated);
    row["walk_complete"] = json!(facts.walk_complete);
    Ok(row)
}

pub fn census_bink_audio(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let sample_rate_hz = match args.get("sample_rate_hz") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let rate = value
                .as_u64()
                .filter(|rate| *rate > 0 && *rate <= u64::from(u32::MAX));
            match rate {
                Some(rate) => Some(rate as u32),
                None => {
                    return Err(FathomError::new(
                        ErrorCode::InvalidRequest,
                        "sample_rate_hz must be a positive integer".to_string(),
                    ));
                }
            }
        }
    };
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX).ok();
    let target_sha256 = subject.as_ref().map(|entry| entry.sha256.clone());
    let mut evidence = Evidence::new("census_bink_audio", "audio");
    if let Some(subject) = subject {
        evidence.subject = Some(subject);
    }
    // Collect candidate files: the target itself when it
    // is a file, else a bounded sorted walk over the
    // Bink bulk extensions.
    let mut files: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    if path.is_file() {
        files.push((path.clone(), path.file_name().unwrap_or_default().into()));
    } else {
        let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(path.clone(), 0)];
        let mut seen = 0usize;
        while let Some((dir, depth)) = stack.pop() {
            if depth > GAME_WALK_DEPTH_MAX {
                continue;
            }
            let mut entries: Vec<_> = std::fs::read_dir(&dir)
                .map_err(|error| mismatch(format!("cannot walk Bink tree: {error}")))?
                .filter_map(|entry| entry.ok())
                .collect();
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let entry_path = entry.path();
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_dir() {
                    stack.push((entry_path, depth + 1));
                } else if kind.is_file() {
                    seen += 1;
                    if seen > GAME_WALK_FILES_MAX {
                        return Err(mismatch("Bink tree exceeds the walk file bound".into()));
                    }
                    let extension = entry_path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .unwrap_or("")
                        .to_lowercase();
                    if BINK_EXTENSIONS.contains(&extension.as_str()) {
                        let relative = entry_path
                            .strip_prefix(&path)
                            .unwrap_or(&entry_path)
                            .to_path_buf();
                        files.push((entry_path, relative));
                    }
                }
            }
        }
    }
    if files.len() > AUDIO_FILES_MAX {
        return Err(mismatch("Bink census file count exceeds the bound".into()));
    }
    files.sort();
    let mut rows: Vec<Value> = Vec::new();
    let mut by_channels: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    let mut by_status: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut parsed = 0u64;
    let mut total_frames = 0u64;
    let mut total_duration_samples_min = 0u64;
    let mut total_duration_samples_max = 0u64;
    for (file_path, relative) in &files {
        let mut row = census_file(file_path, relative, sample_rate_hz)?;
        row["sha256"] = json!(stream_sha256(file_path)?);
        let status = row["status"].as_str().unwrap_or("unknown").to_string();
        *by_status.entry(status.clone()).or_insert(0) += 1;
        if status == "parsed" || status == "incomplete" {
            let channels = row["channels"]
                .as_u64()
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            *by_channels.entry(channels).or_insert(0) += 1;
        }
        if status == "parsed" {
            parsed += 1;
            total_frames += row["frames"].as_u64().unwrap_or(0);
            total_duration_samples_min += row["duration_samples_min"].as_u64().unwrap_or(0);
            total_duration_samples_max += row["duration_samples_max"].as_u64().unwrap_or(0);
        }
        if status == "incomplete" {
            let limitations = row["limitations"].as_array().cloned().unwrap_or_default();
            for limitation in limitations {
                if let Some(text) = limitation.as_str() {
                    evidence
                        .add_unknown("bink bulk parse", format!("{}: {text}", relative.display()));
                }
            }
        }
        rows.push(row);
    }
    let document = json!({"entries": rows});
    let (digest, retention_note) = match &target_sha256 {
        Some(sha) => match proof::retain_export(config, sha, "bink_audio_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        },
        None => (None, None),
    };
    evidence.add_finding(Finding::new(
        "bink_audio_census",
        Confidence::Observed,
        json!({
            "by_channels": by_channels,
            "by_status": by_status,
            "export_digest": digest,
            "files": rows.len(),
            "format": "UE Bink Audio bulk header census (headers only; nothing decoded or played)",
            "parsed": parsed,
            "sample_rate_supplied": sample_rate_hz,
            "target_sha256": target_sha256,
            "total_duration_samples_max": total_duration_samples_max,
            "total_duration_samples_min": total_duration_samples_min,
            "total_frames": total_frames,
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    evidence.add_unknown(
        "sample_rate",
        "the Bink bulk header carries no sample rate; duration is reported in samples, and in seconds only at a caller-supplied sample_rate_hz",
    );
    if target_sha256.is_none() {
        evidence.add_unknown(
            "retention",
            "directory targets carry no single subject hash; the census document is listed but not proof-retained",
        );
    }
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

fn stream_sha256(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)
        .map_err(|error| mismatch(format!("cannot open Bink candidate: {error}")))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65_536];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| mismatch(format!("cannot read Bink candidate: {error}")))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build one subframe: u16 size word, then
    /// `size + filler` bytes where the table form
    /// carries 2 trailing bytes (total = size + 4) and
    /// the tail short form does not (total = size + 2).
    fn subframe(size: u16, long_form: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&size.to_le_bytes());
        let data = size as usize + if long_form { 2 } else { 0 };
        out.extend(vec![0xA5u8; data]);
        out
    }

    /// Build one frame from per-channel subframe sizes.
    fn frame(sizes: &[u16], long_form: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for size in sizes {
            out.extend(subframe(*size, long_form));
        }
        out
    }

    /// Build one segment: header, table (entries are
    /// the frames' byte lengths), frames, then the
    /// caller-supplied tail bytes. `count` in the
    /// header is entries + 1 (the tail frame).
    fn segment(channels: u32, frames: &[Vec<u8>], tail: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"SEEK");
        out.extend_from_slice(&(WINDOW_PER_CHANNEL * channels).to_le_bytes());
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&((frames.len() + 1) as u32).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        for built in frames {
            out.extend_from_slice(&(built.len() as u16).to_le_bytes());
        }
        out.extend_from_slice(&TABLE_SENTINEL.to_le_bytes());
        for built in frames {
            out.extend_from_slice(built);
        }
        out.extend_from_slice(&tail);
        out
    }

    fn mono_stream() -> Vec<u8> {
        // Two table frames (100 and 40 payload bytes)
        // plus a terminated tail frame.
        let frames = vec![frame(&[100], true), frame(&[40], true)];
        let mut tail = vec![0xFF, 0xFF];
        tail.extend(frame(&[36], true));
        segment(1, &frames, tail)
    }

    #[test]
    fn validation_mono_terminated_stream() {
        let bytes = mono_stream();
        let facts = bink_facts(&bytes);
        assert!(facts.limitations.is_empty(), "{:?}", facts.limitations);
        assert!(facts.walk_complete);
        assert!(facts.terminated);
        assert_eq!(facts.channels, Some(1));
        assert_eq!(facts.segments, 1);
        assert_eq!(facts.frames, 3);
        assert_eq!(facts.seek_window_samples, Some(491_520));
        assert_eq!(facts.duration_samples_min, Some(2 * 1_920));
        assert_eq!(facts.duration_samples_max, Some(3 * 1_920));
        assert_eq!(facts.frame_size_min, Some(44));
        assert_eq!(facts.frame_size_max, Some(104));
    }

    #[test]
    fn validation_stereo_short_tail_stream() {
        let frames = vec![frame(&[100, 60], true), frame(&[36, 36], true)];
        let tail = frame(&[200, 120], false);
        let bytes = segment(2, &frames, tail);
        let facts = bink_facts(&bytes);
        assert!(facts.limitations.is_empty(), "{:?}", facts.limitations);
        assert!(facts.walk_complete);
        assert!(!facts.terminated);
        assert_eq!(facts.channels, Some(2));
        assert_eq!(facts.frames, 3);
        assert_eq!(facts.seek_window_samples, Some(983_040));
    }

    #[test]
    fn validation_two_segment_stream() {
        let first = segment(1, &[frame(&[80], true)], frame(&[52], false));
        let frames = vec![frame(&[64], true)];
        let mut tail = vec![0xFF, 0xFF];
        tail.extend(frame(&[28], true));
        let second = segment(1, &frames, tail);
        let mut bytes = first;
        bytes.extend(second);
        let facts = bink_facts(&bytes);
        assert!(facts.limitations.is_empty(), "{:?}", facts.limitations);
        assert!(facts.walk_complete);
        assert!(facts.terminated);
        assert_eq!(facts.segments, 2);
        assert_eq!(facts.frames, 4);
        assert_eq!(facts.duration_samples_max, Some(4 * 1_920));
    }

    #[test]
    fn validation_stereo_split_tail_stream() {
        // Segment 1 ends in a split tail: subframe,
        // 0x9999, subframe. Segment 2 is terminated.
        let mut tail = frame(&[90], false);
        tail.extend_from_slice(&SEGMENT_SPLIT_WORD.to_le_bytes());
        tail.extend(frame(&[70], false));
        let first = segment(2, &[frame(&[100, 100], true)], tail);
        let mut tail2 = vec![0xFF, 0xFF];
        tail2.extend(frame(&[36, 36], true));
        let second = segment(2, &[frame(&[48, 48], true)], tail2);
        let mut bytes = first;
        bytes.extend(second);
        let facts = bink_facts(&bytes);
        assert!(facts.limitations.is_empty(), "{:?}", facts.limitations);
        assert!(facts.walk_complete);
        assert_eq!(facts.segments, 2);
        assert_eq!(facts.frames, 4);
        assert_eq!(facts.channels, Some(2));
    }

    #[test]
    fn validation_stereo_terminated_flush_tail() {
        // Corpus form (the #253 holding's stereo
        // streams): the terminated tail is a single
        // long-form flush subframe, not one per channel.
        let frames = vec![frame(&[100, 60], true)];
        let mut tail = vec![0xFF, 0xFF];
        tail.extend(frame(&[36], true));
        let bytes = segment(2, &frames, tail);
        let facts = bink_facts(&bytes);
        assert!(facts.limitations.is_empty(), "{:?}", facts.limitations);
        assert!(facts.walk_complete);
        assert!(facts.terminated);
        assert_eq!(facts.channels, Some(2));
        assert_eq!(facts.frames, 2);
    }

    #[test]
    fn validation_frame_decomposition_counts() {
        // A stereo frame whose channels differ in size
        // still consumes its entry exactly.
        let bytes = frame(&[100, 60], true);
        assert_eq!(decompose_frame(&bytes, 0, bytes.len() as u32, 4), Some(2));
        let mono = frame(&[100], true);
        assert_eq!(decompose_frame(&mono, 0, mono.len() as u32, 4), Some(1));
    }

    #[test]
    fn adversarial_planted_sentinel_corruption_is_caught() {
        // Planted control: corrupt the table sentinel.
        // A parser that did not check it would walk on
        // and report a clean census; this one must not.
        let mut bytes = mono_stream();
        let sentinel_at = SEGMENT_HEADER_BYTES + 2 * 2;
        bytes[sentinel_at] = 0x98;
        bytes[sentinel_at + 1] = 0x99;
        let facts = bink_facts(&bytes);
        assert!(!facts.walk_complete);
        assert!(facts.duration_samples_max.is_none());
        assert!(
            facts
                .limitations
                .iter()
                .any(|note| note.contains("sentinel")),
            "{:?}",
            facts.limitations
        );
    }

    #[test]
    fn adversarial_truncated_table_is_incomplete() {
        let mut bytes = mono_stream();
        bytes.truncate(SEGMENT_HEADER_BYTES + 2);
        let facts = bink_facts(&bytes);
        assert!(!facts.walk_complete);
        assert_eq!(facts.frames, 0);
        assert!(facts.duration_samples_max.is_none());
    }

    #[test]
    fn adversarial_overshooting_subframe_is_incomplete() {
        // The first frame's subframe claims more bytes
        // than its table entry holds.
        let frames = vec![frame(&[100], true)];
        let mut bytes = segment(1, &frames, frame(&[36], false));
        let frame_at = SEGMENT_HEADER_BYTES + 2 * 2;
        bytes[frame_at] = 0xFF;
        bytes[frame_at + 1] = 0xFF;
        let facts = bink_facts(&bytes);
        assert!(!facts.walk_complete);
        assert!(
            facts
                .limitations
                .iter()
                .any(|note| note.contains("subframe"))
        );
    }

    #[test]
    fn adversarial_unresolvable_tail_is_incomplete() {
        // Trailing garbage after the table frames: no
        // tail form lands on EOF or a next segment.
        let frames = vec![frame(&[100], true)];
        let mut tail = frame(&[36], false);
        tail.extend_from_slice(&[1, 2, 3, 4, 5]);
        let bytes = segment(1, &frames, tail);
        let facts = bink_facts(&bytes);
        assert!(!facts.walk_complete);
        assert!(facts.limitations.iter().any(|note| note.contains("tail")));
    }

    #[test]
    fn adversarial_window_channel_mismatch_is_flagged() {
        // Mono window word over stereo frames: the
        // walk completes but the cross-check must flag
        // the disagreement rather than pass silently.
        let frames = vec![frame(&[100, 60], true)];
        let mut bytes = segment(2, &frames, frame(&[36, 36], false));
        bytes[4..8].copy_from_slice(&WINDOW_PER_CHANNEL.to_le_bytes());
        let facts = bink_facts(&bytes);
        assert!(facts.walk_complete);
        assert!(
            facts
                .limitations
                .iter()
                .any(|note| note.contains("seek window")),
            "{:?}",
            facts.limitations
        );
    }

    #[test]
    fn adversarial_non_bink_and_empty_inputs_yield_no_facts() {
        for bytes in [&b"RIFF"[..], b"OggS", b"", b"SEE", b"SEEK"] {
            let facts = bink_facts(bytes);
            assert_eq!(facts.frames, 0);
            assert!(!facts.walk_complete);
            assert!(facts.channels.is_none());
        }
        // A bare SEEK with a zero frame count is named,
        // not silently passed.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"SEEK");
        bytes.extend_from_slice(&WINDOW_PER_CHANNEL.to_le_bytes());
        bytes.extend_from_slice(&[0; 9]);
        let facts = bink_facts(&bytes);
        assert!(!facts.walk_complete);
        assert!(facts.limitations.iter().any(|note| note.contains("zero")));
    }
}
