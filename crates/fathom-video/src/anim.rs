//! The animation-technique census (anim-census lane,
//! 2026-12-03): `census_animation_techniques`.
//!
//! Ingests a local video file and discerns what animation
//! tools/techniques produced it — data kind (sparse hand-
//! authored keys vs dense pose estimation vs code-authored
//! clip data), groove channel, secondary motion, face track,
//! camera grammar, shading class — emitting a retained
//! `fathom-anim-census/1` artefact whose every axis verdict
//! carries a confidence and the measured evidence for it.
//! Classification is probabilistic and reads that way; measured
//! facts are findings, verdicts are inferences from them, and
//! coverage the pipeline could not establish is an unknown,
//! never a verdict.
//!
//! The pipeline is CPU-only and deterministic: ffprobe +
//! ffmpeg gray decodes (the configured sampler program and its
//! ffprobe sibling), then pure feature mathematics
//! (`animfeat`). No wall-clock value enters the artefact, so
//! twin runs over the same bytes are byte-identical.
//!
//! Timing discipline: frames are decoded once each with their
//! presentation times (no constant-rate padding), and every
//! index-to-seconds conversion in the census reads that clock —
//! a variable-rate source is timed by its own presentation
//! times, never by the container's declared average rate. The
//! artefact's `media.timebase` block states the clock and its
//! interval spread.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, Subject, subject_for_file_with_bound};
use fathom_core::limits::{
    ANIM_ANALYSIS_EDGE, ANIM_DEFAULT_SECONDS, ANIM_FRAMES_MAX, OUTPUT_BYTES_MAX, VIDEO_BYTES_MAX,
};
use fathom_core::paths;
use fathom_core::registry::{Registry, optional_str, require_str};

use crate::animfeat::{
    GrayFrames, band_centroid_y, band_energy, coupling, cut_count, extent_series, global_shifts,
    groove_scan_timed, held_stats, jerk_stats_timed, lag_within_seconds, motion_series,
    shading_stats, subject_series,
};
use crate::fetch::process_run_with;

pub const CENSUS_FORMAT: &str = "fathom-anim-census/1";
/// The face-axis verdict when the tool failed to decode the face
/// window: nothing was looked at, unlike `unobserved`.
pub(crate) const FACE_DECODE_FAILED: &str = "decode_failed";
pub const POSE_TRACK_FORMAT: &str = "fathom-pose-track/1";

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

/// The ffprobe sibling of the configured sampler program
/// (the observe lane's pattern).
fn ffprobe_program(config: &Config) -> PathBuf {
    let sampler = config.video.sampler_program.as_path();
    if sampler.file_name().and_then(|name| name.to_str()) == Some("ffmpeg") {
        sampler.with_file_name("ffprobe")
    } else {
        PathBuf::from("ffprobe")
    }
}

fn parse_frame_rate(raw: Option<&str>) -> Option<f64> {
    let raw = raw?;
    if let Some((top, bottom)) = raw.split_once('/') {
        let top: f64 = top.parse().ok()?;
        let bottom: f64 = bottom.parse().ok()?;
        if bottom > 0.0 && top > 0.0 {
            return Some(top / bottom);
        }
        return None;
    }
    raw.parse::<f64>().ok().filter(|value| *value > 0.0)
}

pub(crate) struct Probe {
    pub(crate) width: usize,
    pub(crate) height: usize,
    pub(crate) fps: f64,
    pub(crate) duration_s: f64,
    pub(crate) frames_declared: Option<usize>,
}

pub(crate) fn probe_media(
    config: &Config,
    media: &Path,
    scratch: &Path,
) -> Result<Probe, FathomError> {
    let program = ffprobe_program(config);
    let args: Vec<String> = vec![
        "-v".into(),
        "error".into(),
        "-show_streams".into(),
        "-show_format".into(),
        "-of".into(),
        "json".into(),
        media.to_string_lossy().into_owned(),
    ];
    let outcome = process_run_with(
        program.as_os_str(),
        &args,
        scratch,
        Duration::from_secs(120),
        OUTPUT_BYTES_MAX,
    )?;
    if outcome.timed_out || outcome.exit_code != Some(0) {
        return Err(FathomError::new(
            ErrorCode::ProviderUnavailable,
            format!(
                "ffprobe could not read the target media: {}",
                String::from_utf8_lossy(&outcome.stderr)
                    .chars()
                    .take(300)
                    .collect::<String>()
            ),
        ));
    }
    let document: Value = serde_json::from_slice(&outcome.stdout).map_err(|error| {
        FathomError::new(
            ErrorCode::UnreadableOutput,
            format!("ffprobe returned unparseable JSON: {error}"),
        )
    })?;
    let streams = document
        .get("streams")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let video = streams
        .iter()
        .find(|s| s.get("codec_type").and_then(Value::as_str) == Some("video"))
        .ok_or_else(|| invalid("the target carries no video stream"))?;
    let width = video.get("width").and_then(Value::as_u64).unwrap_or(0) as usize;
    let height = video.get("height").and_then(Value::as_u64).unwrap_or(0) as usize;
    if width == 0 || height == 0 {
        return Err(invalid("the video stream declares no dimensions"));
    }
    let fps = parse_frame_rate(
        video
            .get("avg_frame_rate")
            .and_then(Value::as_str)
            .or_else(|| video.get("r_frame_rate").and_then(Value::as_str)),
    )
    .ok_or_else(|| invalid("the video stream declares no usable frame rate"))?;
    let duration_s = document
        .pointer("/format/duration")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<f64>().ok())
        .or_else(|| video.get("duration").and_then(Value::as_f64))
        .unwrap_or(0.0);
    let frames_declared = video
        .get("nb_frames")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<usize>().ok())
        .or_else(|| {
            video
                .get("nb_frames")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
        });
    Ok(Probe {
        width,
        height,
        fps,
        duration_s,
        frames_declared,
    })
}

/// Decode gray8 frames at the requested scale into memory.
///
/// Kept nominal-clock form over the shared `decode_gray_with` core
/// (census-VFR cure design). Production callers migrated to
/// `decode_gray_timed` with the PTS landing, so this wrapper has no
/// caller in the merged tree; it stays as the crate's nominal-clock
/// entry until that form is retired.
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_gray(
    config: &Config,
    media: &Path,
    scratch: &Path,
    out_w: usize,
    out_h: usize,
    start_s: Option<f64>,
    seconds: Option<f64>,
    crop_top_frac: Option<f64>,
) -> Result<GrayFrames, FathomError> {
    decode_gray_with(
        config,
        media,
        scratch,
        (out_w, out_h),
        start_s,
        seconds,
        crop_top_frac,
        false,
    )
    .map(|(frames, _)| frames)
}

/// Decode every source frame exactly once (no constant-rate padding or
/// dropping) and return each frame's presentation time in ms,
/// relative to the first decoded frame. The times come from the same
/// ffmpeg run that produced the frames, so they cannot drift apart;
/// a count disagreement (for example a truncated log) or a time that
/// does not strictly increase is refused, never patched.
pub(crate) fn decode_gray_timed(
    config: &Config,
    media: &Path,
    scratch: &Path,
    dims: (usize, usize),
    start_s: Option<f64>,
    seconds: Option<f64>,
) -> Result<(GrayFrames, Vec<f64>), FathomError> {
    decode_gray_with(config, media, scratch, dims, start_s, seconds, None, true)
}

/// Presentation times (ms, first frame = 0) from ffmpeg `showinfo`
/// lines; other stderr lines are ignored.
pub(crate) fn parse_showinfo_pts_ms(stderr: &str) -> Result<Vec<f64>, FathomError> {
    let mut out = Vec::new();
    for line in stderr.lines().filter(|l| l.contains("Parsed_showinfo")) {
        let Some(rest) = line.split(" pts_time:").nth(1) else {
            continue;
        };
        let token = rest.split_whitespace().next().unwrap_or("");
        let seconds: f64 = token.parse().map_err(|_| {
            FathomError::new(
                ErrorCode::UnreadableOutput,
                format!("unparseable frame time {token:?} in the decoder log"),
            )
        })?;
        if !seconds.is_finite() {
            return Err(FathomError::new(
                ErrorCode::UnreadableOutput,
                format!("non-finite frame time {token:?} in the decoder log"),
            ));
        }
        out.push(seconds * 1000.0);
    }
    if let Some(first) = out.first().copied() {
        for t in &mut out {
            *t -= first;
        }
    }
    if out.windows(2).any(|w| w[1] <= w[0]) {
        return Err(FathomError::new(
            ErrorCode::UnreadableOutput,
            "decoded frame times do not strictly increase",
        ));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn decode_gray_with(
    config: &Config,
    media: &Path,
    scratch: &Path,
    (out_w, out_h): (usize, usize),
    start_s: Option<f64>,
    seconds: Option<f64>,
    crop_top_frac: Option<f64>,
    timed: bool,
) -> Result<(GrayFrames, Vec<f64>), FathomError> {
    let raw_path = scratch.join(format!(
        "frames-{}-{}-{}.gray",
        out_w,
        out_h,
        start_s.map(|s| (s * 1000.0) as u64).unwrap_or(0)
    ));
    // showinfo reports at info level; -nostats keeps progress lines out.
    let level = if timed { "info" } else { "error" };
    let mut args: Vec<String> = Vec::new();
    if timed {
        args.push("-nostats".into());
    }
    args.push("-v".into());
    args.push(level.into());
    if let Some(start) = start_s {
        args.push("-ss".into());
        args.push(format!("{start:.3}"));
    }
    // Before -i: as an output option, -t cuts after the filters, and
    // showinfo has then logged a frame that the cut drops.
    if let Some(seconds) = seconds {
        args.push("-t".into());
        args.push(format!("{seconds:.3}"));
    }
    args.push("-i".into());
    args.push(media.to_string_lossy().into_owned());
    let mut filter = String::new();
    if let Some(frac) = crop_top_frac {
        filter.push_str(&format!("crop=iw:floor(ih*{frac}/2)*2:0:0,"));
    }
    filter.push_str(&format!("scale={out_w}:{out_h}:flags=area,format=gray"));
    if timed {
        filter.push_str(",showinfo");
    }
    args.push("-vf".into());
    args.push(filter);
    if timed {
        args.push("-fps_mode".into());
        args.push("passthrough".into());
    }
    args.push("-f".into());
    args.push("rawvideo".into());
    args.push(raw_path.to_string_lossy().into_owned());
    let outcome = process_run_with(
        config.video.sampler_program.as_os_str(),
        &args,
        scratch,
        Duration::from_secs(900),
        OUTPUT_BYTES_MAX,
    )?;
    if outcome.timed_out || outcome.exit_code != Some(0) {
        return Err(FathomError::new(
            ErrorCode::ProviderUnavailable,
            format!(
                "ffmpeg could not decode the target media: {}",
                String::from_utf8_lossy(&outcome.stderr)
                    .chars()
                    .take(300)
                    .collect::<String>()
            ),
        ));
    }
    let data = std::fs::read(&raw_path).map_err(|error| {
        FathomError::new(
            ErrorCode::UnreadableOutput,
            format!("the decoded frame buffer is unreadable: {error}"),
        )
    })?;
    let stride = out_w * out_h;
    if stride == 0 || !data.len().is_multiple_of(stride) {
        return Err(FathomError::new(
            ErrorCode::UnreadableOutput,
            "the decoded frame buffer is not a whole number of frames",
        ));
    }
    let frames = GrayFrames {
        width: out_w,
        height: out_h,
        fps: 0.0, // caller stamps the rate
        data,
    };
    if !timed {
        return Ok((frames, Vec::new()));
    }
    let pts_ms = parse_showinfo_pts_ms(&String::from_utf8_lossy(&outcome.stderr))?;
    if pts_ms.len() != frames.len() {
        return Err(FathomError::new(
            ErrorCode::UnreadableOutput,
            format!(
                "the decoder logged {} frame times for {} decoded frames; refusing to guess the timeline",
                pts_ms.len(),
                frames.len()
            ),
        ));
    }
    Ok((frames, pts_ms))
}

fn analysis_dims(width: usize, height: usize) -> (usize, usize) {
    let edge = ANIM_ANALYSIS_EDGE as usize;
    let long = width.max(height) as f64;
    let scale = (edge as f64 / long).min(1.0);
    let w = (((width as f64 * scale) as usize) / 2 * 2).max(16);
    let h = (((height as f64 * scale) as usize) / 2 * 2).max(16);
    (w, h)
}

fn median(values: &[f32]) -> f32 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    sorted[sorted.len() / 2]
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// Which clock timed the census, with the source interval spread:
/// the census always decodes on presentation times, so the clock
/// is the source's own; the spread is the evidence of how far the
/// source's rate wandered from a constant one.
fn census_timebase(frame_ms: &[f64]) -> Value {
    let mut deltas: Vec<f64> = frame_ms.windows(2).map(|w| w[1] - w[0]).collect();
    if deltas.is_empty() {
        return json!({"clock": "presentation_time", "frames": frame_ms.len()});
    }
    deltas.sort_by(f64::total_cmp);
    let mut distinct: Vec<i64> = deltas.iter().map(|d| (d * 100.0).round() as i64).collect();
    distinct.dedup();
    json!({
        "clock": "presentation_time",
        "frames": frame_ms.len(),
        "interval_ms": {
            "min": round3(deltas[0]),
            "median": round3(deltas[deltas.len() / 2]),
            "max": round3(deltas[deltas.len() - 1]),
            "distinct_at_10us": distinct.len(),
        },
    })
}

// ----------------------------------------------------------------
// Face stage: eye-pair template over the close-up window.
// ----------------------------------------------------------------

struct FaceOutcome {
    verdict: String,
    confidence: f32,
    evidence: Value,
}

fn eye_darkness(frame: &[u8], w: usize, x: usize, y: usize, rw: usize, rh: usize, thr: f32) -> f32 {
    let h = frame.len() / w.max(1);
    let mut dark = 0_u64;
    let mut total = 0_u64;
    for yy in y..(y + rh).min(h) {
        for xx in x..(x + rw).min(w) {
            total += 1;
            if (frame[yy * w + xx] as f32) < thr {
                dark += 1;
            }
        }
    }
    if total == 0 {
        0.0
    } else {
        dark as f32 / total as f32
    }
}

/// Score one candidate face box: both eye spots dark against
/// the cheek band, discounted by forehead darkness (hair).
/// Returns (score, dark_left, dark_right).
fn face_box_score(frame: &[u8], w: usize, x: usize, y: usize, bw: usize) -> (f32, f32, f32) {
    let bh = (bw as f32 * 1.3) as usize;
    let cheek_y = y + (bh as f32 * 0.62) as usize;
    let cheek_h = ((bh as f32 * 0.18) as usize).max(2);
    let mut cheek_vals: Vec<u8> = Vec::new();
    for yy in cheek_y..cheek_y + cheek_h {
        for xx in (x + (bw as f32 * 0.15) as usize)..(x + (bw as f32 * 0.85) as usize) {
            if yy * w + xx < frame.len() {
                cheek_vals.push(frame[yy * w + xx]);
            }
        }
    }
    if cheek_vals.len() < 16 {
        return (0.0, 0.0, 0.0);
    }
    cheek_vals.sort_unstable();
    let cheek_med = cheek_vals[cheek_vals.len() / 2] as f32;
    let thr = cheek_med - 38.0;
    let ew = ((bw as f32 * 0.24) as usize).max(2);
    let eh = ((bh as f32 * 0.16) as usize).max(2);
    let ey = y + (bh as f32 * 0.38) as usize;
    let dark_l = eye_darkness(frame, w, x + (bw as f32 * 0.14) as usize, ey, ew, eh, thr);
    let dark_r = eye_darkness(frame, w, x + (bw as f32 * 0.62) as usize, ey, ew, eh, thr);
    let fore = eye_darkness(
        frame,
        w,
        x + (bw as f32 * 0.2) as usize,
        y + (bh as f32 * 0.08) as usize,
        (bw as f32 * 0.6) as usize,
        ((bh as f32 * 0.16) as usize).max(2),
        thr,
    );
    (dark_l.min(dark_r) - 0.35 * fore, dark_l, dark_r)
}

/// Step events in an eye-openness series: short excursions
/// from the median baseline — the register-before-the-change
/// signature of an authored morph track.
#[cfg(test)]
fn step_events(series: &[f32], fps: f64) -> (usize, f32) {
    let times: Vec<f64> = (0..series.len()).map(|i| i as f64 / fps).collect();
    step_events_timed(series, &times)
}

/// Whether an excursion spanning samples [start, end) of a
/// presentation-time clock reads as a step event: at least two
/// samples wide, with a true duration in the 0.03..=0.5 s band.
/// The duration runs to the first sample after the excursion
/// (the frame that ends it); a trailing excursion closes with
/// its last interval.
fn step_run_counts(times_s: &[f64], start: usize, end: usize) -> bool {
    if end - start < 2 {
        return false;
    }
    let n = times_s.len();
    let dur = if end < n {
        times_s[end] - times_s[start]
    } else if n >= 2 {
        times_s[n - 1] - times_s[start] + (times_s[n - 1] - times_s[n - 2])
    } else {
        0.0
    };
    (0.03..=0.5).contains(&dur)
}

/// Step events on a presentation-time clock: excursion durations
/// are read from the source clock, so an authored morph keeps
/// its true length through a rate change.
fn step_events_timed(series: &[f32], times_s: &[f64]) -> (usize, f32) {
    if series.len() < 10 || times_s.len() != series.len() {
        return (0, 0.0);
    }
    let base = median(series);
    let devs: Vec<f32> = series.iter().map(|v| (v - base).abs()).collect();
    let mad = median(&devs);
    let thr = (3.5 * mad).max(0.03);
    let mut events = 0_usize;
    let mut run_start: Option<usize> = None;
    for (i, d) in devs.iter().enumerate() {
        if *d > thr {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(s0) = run_start.take()
            && step_run_counts(times_s, s0, i)
        {
            events += 1;
        }
    }
    if let Some(s0) = run_start.take()
        && step_run_counts(times_s, s0, series.len())
    {
        events += 1;
    }
    (events, thr)
}

#[allow(clippy::too_many_arguments)]
fn face_stage(
    config: &Config,
    target: &Path,
    scratch: &Path,
    probe: &Probe,
    subject: &crate::animfeat::SubjectSeries,
    analysis_h: usize,
    frame_ms: &[f64],
) -> FaceOutcome {
    let unobserved = |reason: &str| FaceOutcome {
        verdict: "unobserved".into(),
        confidence: 0.0,
        evidence: json!({"reason": reason}),
    };
    let n = subject.top.len();
    if n == 0 || analysis_h == 0 {
        return unobserved("no subject geometry to locate a face window from");
    }
    // The production's own close-up: the 3 s window (of
    // presentation time) where the subject stands largest in frame.
    if frame_ms.len() != n || frame_ms[n - 1] - frame_ms[0] < 3000.0 {
        return unobserved("the clip is shorter than one face window");
    }
    let heights: Vec<f32> = subject
        .top
        .iter()
        .zip(subject.bot.iter())
        .map(|(t, b)| b - t)
        .collect();
    // Window starts on 0.5 s marks of the presentation clock; a
    // window holds every frame within 3.0 s of its start and must
    // span the full 3.0 s with at least 10 frames to read a median.
    let mut best: (f32, usize, usize) = (0.0, 0, 0);
    let mut mark = frame_ms[0];
    let last_mark = frame_ms[n - 1] - 3000.0;
    while mark <= last_mark + 1.0 {
        let start = frame_ms.partition_point(|t| *t < mark);
        if start < n {
            let end = frame_ms.partition_point(|t| *t <= frame_ms[start] + 3000.0);
            if end - start >= 10 && frame_ms[end - 1] - frame_ms[start] >= 2999.0 {
                let med = median(&heights[start..end]);
                if med > best.0 {
                    best = (med, start, end);
                }
            }
        }
        mark += 500.0;
    }
    let (win_height, win_start, win_end) = best;
    let win = win_end - win_start;
    if win == 0 {
        return unobserved("no 3 s window is fully covered by frames");
    }
    if win_height < 0.45 * analysis_h as f32 {
        return FaceOutcome {
            verdict: "unobserved".into(),
            confidence: 0.0,
            evidence: json!({
                "reason": "the subject never fills enough of the frame to read a face",
                "window_subject_height_frac": round3((win_height / analysis_h as f32) as f64),
            }),
        };
    }
    let diag = json!({
        "window_subject_height_frac": round3((win_height / analysis_h as f32) as f64),
    });
    let cropped = (0..win)
        .filter(|k| subject.top[win_start + k] <= 1.5)
        .count() as f32
        / win as f32;
    let start_s = frame_ms[win_start] / 1000.0;
    // Native-resolution decode of the window's top band.
    let scale = (768.0 / probe.width as f64).min(1.0);
    let dw = (((probe.width as f64 * scale) as usize) / 2 * 2).max(16);
    let dh_full = (((probe.height as f64 * scale) as usize) / 2 * 2).max(16);
    let dh = ((dh_full as f64 * 0.48) as usize / 2 * 2).max(16);
    let decoded = decode_gray_with(
        config,
        target,
        scratch,
        (dw, dh),
        Some(start_s),
        Some(3.2),
        Some(0.48),
        true,
    );
    // The window was chosen for holding at least 10 analyzed frames, so
    // a shorter decode is a failure too, never a reading of the face.
    let decoded = decoded.and_then(|(hi, hi_ms)| {
        if hi.len() < 10 {
            return Err(FathomError::new(
                ErrorCode::Truncated,
                format!(
                    "the window decoded {} frames, of at least 10 it holds",
                    hi.len()
                ),
            ));
        }
        Ok((hi, hi_ms))
    });
    let (hi, hi_ms) = match decoded {
        Ok(pair) => pair,
        Err(error) => {
            return FaceOutcome {
                verdict: FACE_DECODE_FAILED.into(),
                confidence: 0.0,
                evidence: json!({
                    "reason": "the face-window decode failed",
                    "error_code": error.code.as_str(),
                    // Past a colon is raw decoder output, which carries
                    // addresses; the census must stay byte-stable.
                    "error": error.message.split(": ").next(),
                    "window_start_s": round3(start_s),
                    "window_subject_height_frac": diag["window_subject_height_frac"],
                    "head_cropped_frac_in_closeup_window": round3(cropped as f64),
                }),
            };
        }
    };
    // Median frame of the window for the box search.
    let stride = hi.width * hi.height;
    let mut med_frame = vec![0_u8; stride];
    {
        let sample_count = hi.len().min(30);
        let picks: Vec<usize> = (0..sample_count)
            .map(|k| k * hi.len() / sample_count.max(1))
            .collect();
        let mut column: Vec<u8> = Vec::with_capacity(picks.len());
        for px in 0..stride {
            column.clear();
            for &fi in &picks {
                column.push(hi.data[fi * stride + px]);
            }
            let mid = column.len() / 2;
            column.select_nth_unstable(mid);
            med_frame[px] = column[mid];
        }
    }
    // Head band in crop coordinates: subject top/extent scaled.
    let ratio = dh as f32 / analysis_h as f32;
    let head_top = (median(&subject.top[win_start..win_start + win]) * ratio).max(0.0) as usize;
    let head_ext = win_height * ratio;
    let mut best_box: Option<(f32, usize, usize, usize)> = None; // (score, x, y, bw)
    let mut bw = (head_ext * 0.14) as usize;
    while (bw as f32) < head_ext * 0.42 {
        let bh = (bw as f32 * 1.3) as usize;
        let x_max = hi.width.saturating_sub(bw);
        let y_lo = head_top.saturating_sub((head_ext * 0.05) as usize);
        let y_hi = (head_top + (head_ext * 0.24) as usize).min(hi.height.saturating_sub(bh));
        let x_step = (bw / 8).max(2);
        let y_step = (bh / 10).max(2);
        let mut y = y_lo;
        while y <= y_hi {
            let mut x = 0_usize;
            while x <= x_max {
                let (score, _, _) = face_box_score(&med_frame, hi.width, x, y, bw);
                if best_box.map(|(s, _, _, _)| score > s).unwrap_or(true) {
                    best_box = Some((score, x, y, bw));
                }
                x += x_step;
            }
            y += y_step;
        }
        bw += ((head_ext * 0.03) as usize).max(2);
    }
    let (bx, by, bw) = match best_box {
        Some((s, x, y, w)) if s >= 0.10 => (x, y, w),
        other => {
            let best_score = other.map(|(s, _, _, _)| s).unwrap_or(0.0);
            // A ~zero best score over a searched head band means
            // no frontal face is presented anywhere in the
            // window — cropped out, averted, or occluded; the
            // evidence fields say which. A marginal score stays
            // unobserved: the template may have failed on a face
            // that IS presented, and that is not upgraded.
            if cropped >= 0.5 || best_score < 0.02 {
                return FaceOutcome {
                    verdict: "absent_not_framed".into(),
                    confidence: 0.8,
                    evidence: json!({
                        "head_cropped_frac_in_closeup_window": round3(cropped as f64),
                        "window_start_s": round3(start_s),
                        "window_subject_height_frac": diag["window_subject_height_frac"],
                        "best_box_score": round3(best_score as f64),
                        "note": if cropped >= 0.5 {
                            "the subject's head is cropped out of frame through the production's close-up window; no face performance can be presented there"
                        } else {
                            "the head is in frame through the close-up window but no frontal face is ever presented in it (the eye-pair search scores ~zero over the whole head band); no face performance can be read there"
                        },
                    }),
                };
            }
            return FaceOutcome {
                verdict: "unobserved".into(),
                confidence: 0.0,
                evidence: json!({
                    "reason": "no frontal face could be located in the close-up window",
                    "window_start_s": round3(start_s),
                    "window_subject_height_frac": diag["window_subject_height_frac"],
                    "head_cropped_frac_in_closeup_window": round3(cropped as f64),
                    "best_box_score": round3(best_score as f64),
                }),
            };
        }
    };
    // Track the box through the window; openness per side.
    let (mut cx, mut cy) = (bx as i32, by as i32);
    let (mut open_l, mut open_r, mut valid) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..hi.len() {
        let frame = hi.frame(i);
        let mut best_here: Option<(f32, i32, i32, f32, f32)> = None;
        for dy in [-12, -6, 0, 6, 12] {
            for dx in [-12, -6, 0, 6, 12] {
                let nx = (cx + dx).clamp(0, hi.width.saturating_sub(bw) as i32) as usize;
                let ny = (cy + dy).clamp(
                    0,
                    hi.height.saturating_sub((bw as f32 * 1.3) as usize) as i32,
                ) as usize;
                let (s, dl, dr) = face_box_score(frame, hi.width, nx, ny, bw);
                if best_here.map(|(bs, _, _, _, _)| s > bs).unwrap_or(true) {
                    best_here = Some((s, nx as i32, ny as i32, dl, dr));
                }
            }
        }
        match best_here {
            Some((s, nx, ny, dl, dr)) if s >= 0.05 => {
                cx = nx;
                cy = ny;
                open_l.push(dl);
                open_r.push(dr);
                valid.push(true);
            }
            _ => {
                open_l.push(f32::NAN);
                open_r.push(f32::NAN);
                valid.push(false);
            }
        }
    }
    // Seconds of presentation time the track actually covers:
    // each valid sample covers the interval to the next sample.
    let tracked_seconds: f64 = (0..hi.len().saturating_sub(1))
        .filter(|&i| valid[i])
        .map(|i| (hi_ms[i + 1] - hi_ms[i]) / 1000.0)
        .sum();
    if tracked_seconds < 0.75 {
        if cropped >= 0.5 {
            return FaceOutcome {
                verdict: "absent_not_framed".into(),
                confidence: 0.75,
                evidence: json!({
                    "head_cropped_frac_in_closeup_window": round3(cropped as f64),
                    "window_start_s": round3(start_s),
                    "window_subject_height_frac": diag["window_subject_height_frac"],
                    "tracked_seconds": round3(tracked_seconds),
                }),
            };
        }
        return FaceOutcome {
            verdict: "unobserved".into(),
            confidence: 0.0,
            evidence: json!({
                "reason": "a face was located but could not be tracked long enough to read",
                "window_start_s": round3(start_s),
                "window_subject_height_frac": diag["window_subject_height_frac"],
                "head_cropped_frac_in_closeup_window": round3(cropped as f64),
                "tracked_seconds": round3(tracked_seconds),
            }),
        };
    }
    // Valid samples keep their presentation times: an
    // excursion's duration is read on the source clock, not the
    // declared rate.
    let timed_clean = |series: &[f32]| -> (Vec<f32>, Vec<f64>) {
        let mut values = Vec::new();
        let mut times = Vec::new();
        for (i, v) in series.iter().enumerate() {
            if !v.is_nan() {
                values.push(*v);
                times.push(hi_ms[i] / 1000.0);
            }
        }
        (values, times)
    };
    let (clean_l, times_l) = timed_clean(&open_l);
    let (clean_r, times_r) = timed_clean(&open_r);
    let (events_l, _) = step_events_timed(&clean_l, &times_l);
    let (events_r, _) = step_events_timed(&clean_r, &times_r);
    let base_diff: Vec<f32> = open_l
        .iter()
        .zip(open_r.iter())
        .filter(|(l, r)| !l.is_nan() && !r.is_nan())
        .map(|(l, r)| (l - r).abs())
        .collect();
    let asym = if base_diff.is_empty() {
        0.0
    } else {
        (base_diff.iter().copied().fold(0.0_f32, f32::max) - median(&base_diff)).max(0.0)
    };
    let events = events_l + events_r;
    let asymmetric_event = asym > 0.05 && events_l.abs_diff(events_r) >= 1;
    let evidence = json!({
        "window_start_s": round3(start_s),
        "tracked_seconds": round3(tracked_seconds),
        "eye_events_left": events_l,
        "eye_events_right": events_r,
        "asymmetry_max": round3(asym as f64),
        "head_cropped_frac_in_closeup_window": round3(cropped as f64),
    });
    if events >= 2 || asymmetric_event {
        FaceOutcome {
            verdict: "authored_present".into(),
            confidence: (0.55 + 0.1 * (events.min(4) as f32)).min(0.9),
            evidence,
        }
    } else {
        FaceOutcome {
            verdict: "flat_or_absent".into(),
            confidence: 0.7,
            evidence,
        }
    }
}

// ----------------------------------------------------------------
// Pose-track inventory (optional input artefact).
// ----------------------------------------------------------------

fn pose_track_inventory(path: &Path) -> Result<Value, FathomError> {
    let bytes = std::fs::read(path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("the pose track cannot be read: {error}"),
        )
    })?;
    let document: Value = serde_json::from_slice(&bytes).map_err(|error| {
        FathomError::new(
            ErrorCode::UnreadableOutput,
            format!("the pose track is not valid JSON: {error}"),
        )
    })?;
    if document.get("format").and_then(Value::as_str) != Some(POSE_TRACK_FORMAT) {
        return Err(invalid(format!(
            "the pose track must declare format {POSE_TRACK_FORMAT}"
        )));
    }
    let channels = document
        .get("channels")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("the pose track carries no channels array"))?;
    let class_of = |name: &str| -> &'static str {
        let n = name.to_lowercase();
        if ["face", "blink", "wink", "brow", "mouth", "viseme", "eye"]
            .iter()
            .any(|k| n.contains(k))
        {
            "face"
        } else if ["hair", "cloth", "skirt", "dress"]
            .iter()
            .any(|k| n.contains(k))
        {
            "secondary"
        } else if ["finger", "thumb", "index", "middle", "ring", "pinky"]
            .iter()
            .any(|k| n.contains(k))
        {
            "finger"
        } else {
            "body"
        }
    };
    let mut by_class: std::collections::BTreeMap<&str, Vec<Value>> =
        std::collections::BTreeMap::new();
    for channel in channels {
        let name = channel.get("name").and_then(Value::as_str).unwrap_or("");
        let values: Vec<f32> = channel
            .get("values")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_f64().map(|f| f as f32))
                    .collect()
            })
            .unwrap_or_default();
        let held: Vec<bool> = channel
            .get("held")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().map(|v| v.as_bool().unwrap_or(false)).collect())
            .unwrap_or_default();
        let (activity, held_frac, steps) = if values.len() >= 8 {
            let mean = values.iter().sum::<f32>() / values.len() as f32;
            let var = values.iter().map(|v| (v - mean).powi(2)).sum::<f32>() / values.len() as f32;
            let held_frac = if held.len() == values.len() && !held.is_empty() {
                held.iter().filter(|h| **h).count() as f32 / held.len() as f32
            } else {
                // Zero-variance runs of >= 5 frames read as held.
                let mut held_count = 0_usize;
                let mut run = 1_usize;
                for pair in values.windows(2) {
                    if (pair[1] - pair[0]).abs() < 1e-9 {
                        run += 1;
                    } else {
                        if run >= 5 {
                            held_count += run;
                        }
                        run = 1;
                    }
                }
                if run >= 5 {
                    held_count += run;
                }
                held_count as f32 / values.len() as f32
            };
            let deltas: Vec<f32> = values.windows(2).map(|p| (p[1] - p[0]).abs()).collect();
            let dmad = median(&deltas).max(1e-9);
            let steps = deltas.iter().filter(|d| **d > 6.0 * dmad).count();
            (var.sqrt(), held_frac, steps)
        } else {
            (0.0, 0.0, 0)
        };
        by_class.entry(class_of(name)).or_default().push(json!({
            "name": name,
            "frames": values.len(),
            "activity_std": round3(activity as f64),
            "held_frac": round3(held_frac as f64),
            "step_events": steps,
            "active": activity > 1e-4,
        }));
    }
    let mut summary = json!({});
    for (class, rows) in &by_class {
        let active = rows
            .iter()
            .filter(|r| r["active"].as_bool().unwrap_or(false))
            .count();
        summary[class] = json!({
            "channels": rows.len(),
            "active_channels": active,
            "channels_detail": rows,
        });
    }
    Ok(summary)
}

// ----------------------------------------------------------------
// Retention: census artefacts under the state dir, digest-bound.
// ----------------------------------------------------------------

pub fn census_dir(config: &Config) -> Result<PathBuf, FathomError> {
    paths::state_subdir(config, "anim-census")
}

pub fn validate_census_id(raw: &str) -> Result<&str, FathomError> {
    let valid = raw.len() == 19
        && raw.starts_with("ac_")
        && raw[3..]
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
    if valid {
        Ok(raw)
    } else {
        Err(invalid(format!(
            "argument 'census_id' is not a generated census id: {raw}"
        )))
    }
}

pub(crate) fn census_digest(document: &Value) -> String {
    let mut stripped = document.clone();
    if let Some(object) = stripped.as_object_mut() {
        object.remove("document_digest");
    }
    fathom_core::evidence::sha256_hex(stripped.to_string().as_bytes())
}

pub fn load_census(config: &Config, census_id: &str) -> Result<Value, FathomError> {
    validate_census_id(census_id)?;
    let path = census_dir(config)?.join(format!("{census_id}.json"));
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("no retained census '{census_id}' in this host's store: {error}"),
        )
    })?;
    let document: Value = serde_json::from_slice(&bytes).map_err(|error| {
        FathomError::new(
            ErrorCode::EvidenceIntegrityMismatch,
            format!("the retained census is unparseable: {error}"),
        )
    })?;
    if document.get("format").and_then(Value::as_str) != Some(CENSUS_FORMAT) {
        return Err(FathomError::new(
            ErrorCode::EvidenceIntegrityMismatch,
            "the retained document is not a fathom-anim-census/1 artefact",
        ));
    }
    let stored = document
        .get("document_digest")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if census_digest(&document) != stored {
        return Err(FathomError::new(
            ErrorCode::EvidenceIntegrityMismatch,
            "the retained census no longer hashes to its document digest",
        ));
    }
    Ok(document)
}

// ----------------------------------------------------------------
// The census tool.
// ----------------------------------------------------------------

pub fn census_animation_techniques(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_arg = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_arg))?;
    let max_seconds = match args.get("max_seconds") {
        Some(value) => value
            .as_u64()
            .ok_or_else(|| invalid("argument 'max_seconds' must be a non-negative integer"))?,
        None => ANIM_DEFAULT_SECONDS,
    };
    if !(10..=600).contains(&max_seconds) {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            "max_seconds must be within 10..=600",
        ));
    }
    let subject: Subject = subject_for_file_with_bound(&target, VIDEO_BYTES_MAX)?;

    let scratch_root = paths::state_subdir(config, "anim-scratch")?;
    let scratch = scratch_root.join(format!(
        "run-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&scratch).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot create the census scratch dir: {error}"),
        )
    })?;
    let result = run_census(config, &target, &subject, max_seconds, args, &scratch);
    std::fs::remove_dir_all(&scratch).ok();
    result
}

fn run_census(
    config: &Config,
    target: &Path,
    media_subject: &Subject,
    max_seconds: u64,
    args: &Value,
    scratch: &Path,
) -> Result<Value, FathomError> {
    let probe = probe_media(config, target, scratch)?;
    let (aw, ah) = analysis_dims(probe.width, probe.height);
    let declared_frames = match probe.frames_declared {
        Some(frames) => frames,
        None if probe.duration_s > 0.0 => (probe.duration_s * probe.fps) as usize,
        None => 0,
    };
    let wanted = ((max_seconds as f64 * probe.fps) as usize)
        .min(ANIM_FRAMES_MAX)
        .min(if declared_frames > 0 {
            declared_frames
        } else {
            ANIM_FRAMES_MAX
        });
    let seconds_cap = wanted as f64 / probe.fps;
    let (mut frames, frame_ms) =
        decode_gray_timed(config, target, scratch, (aw, ah), None, Some(seconds_cap))?;
    frames.fps = probe.fps;
    let times_s: Vec<f64> = frame_ms.iter().map(|ms| ms / 1000.0).collect();
    let analyzed = frames.len();
    if analyzed < 24 {
        return Err(invalid(
            "the target decodes to fewer than 24 frames at the analysis scale",
        ));
    }
    let truncated = declared_frames > analyzed;

    // Feature stages.
    let diffs = motion_series(&frames);
    let held = held_stats(&diffs);
    let cuts = cut_count(&diffs);
    let jerk = jerk_stats_timed(&diffs, &times_s);
    let bg = crate::animfeat::background(&frames, 60);
    let subject = subject_series(&frames, &bg);
    let hip_y = band_centroid_y(&subject, 0.42, 0.62);
    let extent = extent_series(&subject);
    let median_extent = median(&extent);
    let observable: Vec<bool> = subject
        .top
        .iter()
        .zip(extent.iter())
        .map(|(_, e)| *e >= 0.5 * median_extent)
        .collect();
    let groove = groove_scan_timed(&hip_y, &extent, &times_s, &observable);
    // Fixed bands from the median bbox for the coupling stage.
    let med_top = median(&subject.top);
    let med_bot = median(&subject.bot);
    let med_ext = (med_bot - med_top).max(1.0);
    let band_rows = |f0: f32, f1: f32| -> (usize, usize) {
        (
            (med_top + f0 * med_ext) as usize,
            ((med_top + f1 * med_ext) as usize).min(ah),
        )
    };
    let (t0, t1) = band_rows(0.28, 0.52);
    let torso_energy = band_energy(&frames, t0, t1);
    let (h0, h1) = band_rows(0.0, 0.30);
    let hair_energy = band_energy(&frames, h0, h1);
    let (s0, s1) = band_rows(0.58, 0.92);
    let skirt_energy = band_energy(&frames, s0, s1);
    let max_lag = lag_within_seconds(&times_s, 0.1);
    let hair_couple = coupling(&hair_energy, &torso_energy, max_lag);
    let skirt_couple = coupling(&skirt_energy, &torso_energy, max_lag);
    let secondary_score = 0.6 * hair_couple + 0.4 * skirt_couple;
    let shading = shading_stats(&frames, &subject);
    let shifts = global_shifts(&frames);
    let face = face_stage(config, target, scratch, &probe, &subject, ah, &frame_ms);

    // Optional pose-track inventory.
    let pose_inventory = match optional_str(args, "pose_track") {
        Some(path) => {
            let pose_path = paths::validate_target(config, Path::new(path))?;
            Some(pose_track_inventory(&pose_path)?)
        }
        None => None,
    };

    // ---- Classification (probabilistic; thresholds carry the
    // prototype margins recorded in the design record).
    let margin = |value: f32, lo: f32, hi: f32| -> f32 {
        if hi <= lo {
            return 0.5;
        }
        ((value - lo) / (hi - lo)).clamp(0.0, 1.0)
    };
    let (data_kind, data_conf) = if held.dup_frac >= 0.5 {
        (
            "code_authored",
            (0.55 + 0.45 * margin(held.dup_frac, 0.5, 1.0)).min(0.97),
        )
    } else if jerk.top5_share >= 0.40 && jerk.ac_peak >= 0.30 {
        (
            "sparse_authored",
            0.5 + 0.45 * margin(jerk.top5_share, 0.40, 0.55).min(margin(jerk.ac_peak, 0.30, 0.50)),
        )
    } else if (held.max_run >= 12 || held.held_frac >= 0.04) && jerk.top5_share < 0.40 {
        (
            "dense_estimation",
            0.5 + 0.45 * margin(jerk.top5_share, 0.40, 0.25),
        )
    } else {
        ("hybrid_or_unknown", 0.3)
    };
    let cadence = if held.dup_frac >= 0.5 {
        "stepped_or_held_plates"
    } else if held.held_frac >= 0.04 || held.max_run >= 12 {
        "full_rate_with_held_gaps"
    } else {
        "full_rate"
    };
    let (groove_verdict, groove_conf) = if groove.windows_scored == 0 {
        ("unobserved", 0.0)
    } else if groove.best_r2 >= 0.25 && groove.sharpness >= 1.5 {
        ("present", 0.5 + 0.45 * margin(groove.best_r2, 0.25, 0.60))
    } else if groove.best_r2 <= 0.18 {
        // The absent bound sits in the measured margin between
        // the controls: the dense-estimation control's q75 reads
        // 0.13 (phrase-rhythm residue leaking through the
        // estimate, not a groove channel) against the authored
        // control's 0.33.
        (
            "absent",
            0.5 + 0.45 * margin(0.18 - groove.best_r2, 0.0, 0.18),
        )
    } else {
        ("weak_or_indeterminate", 0.35)
    };
    let (secondary_verdict, secondary_conf) = if secondary_score >= 0.55 {
        (
            "physics_like",
            0.5 + 0.45 * margin(secondary_score, 0.55, 0.75),
        )
    } else if secondary_score <= 0.48 {
        (
            "absent",
            0.5 + 0.45 * margin(0.48 - secondary_score, 0.0, 0.16),
        )
    } else {
        ("indeterminate", 0.35)
    };
    // Camera: path character from the sampled global shifts and
    // the subject-extent trend (a smooth extent climb is a
    // push-in; jittery shifts are a hand-held or unstable path).
    let shift_speed: Vec<f32> = shifts
        .iter()
        .map(|(x, y)| ((*x as f32).powi(2) + (*y as f32).powi(2)).sqrt())
        .collect();
    let shift_jerk: Vec<f32> = shifts
        .windows(2)
        .map(|p| ((p[1].0 - p[0].0).abs() + (p[1].1 - p[0].1).abs()) as f32)
        .collect();
    let mean_speed = if shift_speed.is_empty() {
        0.0
    } else {
        shift_speed.iter().sum::<f32>() / shift_speed.len() as f32
    };
    let mean_shift_jerk = if shift_jerk.is_empty() {
        0.0
    } else {
        shift_jerk.iter().sum::<f32>() / shift_jerk.len() as f32
    };
    let head_frames = extent.len().min(90);
    let tail_start = extent.len().saturating_sub(90);
    let extent_first = median(&extent[..head_frames]);
    let extent_last = median(&extent[tail_start..]);
    let extent_growth = if extent_first > 0.0 {
        extent_last / extent_first - 1.0
    } else {
        0.0
    };
    let (camera_verdict, camera_conf) = if mean_speed < 0.2 && extent_growth.abs() < 0.08 {
        ("locked", 0.75)
    } else if extent_growth > 0.12 && mean_shift_jerk < 1.2 {
        ("authored_push_in", 0.65)
    } else if mean_shift_jerk >= 2.0 {
        ("handheld_or_unstable", 0.55)
    } else if mean_speed >= 0.2 {
        ("authored_move", 0.55)
    } else {
        ("mixed", 0.4)
    };
    let (shading_verdict, shading_conf) = if shading.flat_block_frac >= 0.55 {
        ("flat_shaded", 0.6)
    } else if shading.dominant_levels >= 8 {
        ("toon_banded", 0.65)
    } else if shading.dominant_levels <= 4 && shading.flat_block_frac < 0.30 {
        ("smooth_gradient", 0.5)
    } else {
        ("mixed", 0.4)
    };
    let route = match (data_kind, secondary_verdict, face.verdict.as_str()) {
        ("code_authored", _, _) => "code_authored_clip_data",
        ("sparse_authored", "physics_like", "authored_present") => "mmd_class_authored_pipeline",
        ("sparse_authored", _, _) => "hand_authored_keyframe_pipeline",
        ("dense_estimation", _, _) => "video_pose_estimation_pipeline",
        _ => "undetermined",
    };

    let axis = |verdict: &str, confidence: f32, evidence: Value| -> Value {
        json!({
            "verdict": verdict,
            "confidence": round3(confidence as f64),
            "evidence": evidence,
        })
    };
    let mut axes = json!({
        "data_kind": axis(data_kind, data_conf, json!({
            "jerk_top5_share": round3(jerk.top5_share as f64),
            "jerk_autocorr_peak": round3(jerk.ac_peak as f64),
            "jerk_autocorr_lag_frames": jerk.ac_lag_frames,
            "jerk_autocorr_lag_ms": round3(jerk.ac_lag_ms),
            "held_frac": round3(held.held_frac as f64),
            "held_run_max_frames": held.max_run,
            "exact_dup_frac": round3(held.dup_frac as f64),
            "motion_mean": round3(diffs.iter().sum::<f32>() as f64 / diffs.len().max(1) as f64),
        })),
        "cadence": axis(cadence, 0.8, json!({
            "fps": round3(probe.fps),
            "held_frac": round3(held.held_frac as f64),
            "held_run_max_frames": held.max_run,
        })),
        "groove": axis(groove_verdict, groove_conf, json!({
            "best_window_r2": round3(groove.best_r2 as f64),
            "bpm_at_best": round3(groove.bpm),
            "spectral_sharpness": round3(groove.sharpness as f64),
            "windows_scored": groove.windows_scored,
        })),
        "secondary_motion": axis(secondary_verdict, secondary_conf, json!({
            "hair_coupling": round3(hair_couple as f64),
            "skirt_coupling": round3(skirt_couple as f64),
            "weighted_score": round3(secondary_score as f64),
            "note": "band-energy coupling with the torso band at short lags; physics chains transmit body accents into hair and skirt, undriven shells decouple. Arm crossings pollute the bands; the verdict reads physics-LIKE, never proven simulated.",
        })),
        "face_track": axis(&face.verdict, face.confidence, face.evidence.clone()),
        "camera": axis(camera_verdict, camera_conf, json!({
            "mean_shift_px": round3(mean_speed as f64),
            "mean_shift_jerk": round3(mean_shift_jerk as f64),
            "extent_growth": round3(extent_growth as f64),
            "cuts": cuts,
        })),
        "shading": axis(shading_verdict, shading_conf, json!({
            "dominant_luma_levels": shading.dominant_levels,
            "flat_block_frac": round3(shading.flat_block_frac as f64),
            "luma_bands_q16": shading.palette_q16,
        })),
    });
    if let Some(inventory) = &pose_inventory {
        axes["pose_track_inventory"] = json!({
            "verdict": "supplied",
            "confidence": 1.0,
            "evidence": inventory,
        });
    }

    let params = json!({
        "max_seconds": max_seconds,
        "analysis_edge": ANIM_ANALYSIS_EDGE,
        "frames_cap": ANIM_FRAMES_MAX,
        "pose_track_supplied": pose_inventory.is_some(),
    });
    let census_id = {
        let digest = fathom_core::evidence::sha256_hex(
            format!(
                "{}|{}|anim-census-{}",
                media_subject.sha256,
                params,
                env!("CARGO_PKG_VERSION")
            )
            .as_bytes(),
        );
        format!("ac_{}", &digest[..16])
    };
    let mut census = json!({
        "format": CENSUS_FORMAT,
        "census_id": census_id,
        "producer": {
            "tool": "census_animation_techniques",
            "provider": "video",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "subject": {
            "path": media_subject.path,
            "sha256": media_subject.sha256,
            "size_bytes": media_subject.size_bytes,
        },
        "media": {
            "width": probe.width,
            "height": probe.height,
            "fps": round3(probe.fps),
            "duration_s": round3(probe.duration_s),
            "frames_declared": declared_frames,
            "frames_analyzed": analyzed,
            "truncated": truncated,
            "timebase": census_timebase(&frame_ms),
        },
        "parameters": params,
        "axes": axes,
        "route_inference": {
            "verdict": route,
            "basis": "the combination of the data_kind, secondary_motion, and face_track axes",
        },
    });
    let digest = census_digest(&census);
    census["document_digest"] = json!(digest);
    let dir = census_dir(config)?;
    let path = dir.join(format!("{census_id}.json"));
    let text = serde_json::to_string_pretty(&census).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot serialize the census artefact: {error}"),
        )
    })?;
    std::fs::write(&path, text).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot retain the census artefact: {error}"),
        )
    })?;

    // Evidence envelope.
    let mut evidence =
        Evidence::new("census_animation_techniques", "video").with_subject(media_subject.clone());
    evidence.coverage.examined = analyzed as u64;
    evidence.coverage.total = declared_frames.max(analyzed) as u64;
    evidence.coverage.exhaustive = !truncated;
    evidence.add_finding(Finding::new(
        "anim_census",
        Confidence::Derived,
        json!({
            "census_id": census_id,
            "document_digest": digest,
            "format": CENSUS_FORMAT,
            "route_inference": route,
            "frames_analyzed": analyzed,
            "truncated": truncated,
        }),
    ));
    if let Some(axes_object) = census["axes"].as_object() {
        for (name, axis_value) in axes_object {
            let confidence = if matches!(
                axis_value["verdict"].as_str(),
                Some("unobserved" | FACE_DECODE_FAILED)
            ) {
                Confidence::Inferred
            } else {
                Confidence::Derived
            };
            evidence.add_finding(Finding::new(
                format!("anim_axis_{name}"),
                confidence,
                axis_value.clone(),
            ));
        }
    }
    if groove.windows_scored == 0 {
        evidence.add_unknown(
            "groove",
            "no full-body-observable window was available to score the groove channel",
        );
    }
    if face.verdict == "unobserved" || face.verdict == FACE_DECODE_FAILED {
        evidence.add_unknown(
            "face_track",
            face.evidence["reason"].as_str().unwrap_or("unobserved"),
        );
    }
    if truncated {
        evidence.add_unknown(
            "full_duration",
            "the analysis was truncated at the frame/second caps; axes describe the analyzed span",
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_census_id_shape() {
        assert!(validate_census_id("ac_0123456789abcdef").is_ok());
        assert!(validate_census_id("ac_0123456789ABCDEF").is_err());
        assert!(validate_census_id("vi_0123456789abcdef").is_err());
        assert!(validate_census_id("ac_short").is_err());
    }

    #[test]
    fn validation_step_events_count_a_wink_like_excursion() {
        // Baseline 0.10 with a 6-frame excursion to 0.45 at 30 fps.
        let mut series = vec![0.10_f32; 300];
        for v in series.iter_mut().skip(100).take(6) {
            *v = 0.45;
        }
        let (events, _) = step_events(&series, 30.0);
        assert_eq!(events, 1);
        let flat = vec![0.10_f32; 300];
        assert_eq!(step_events(&flat, 30.0).0, 0);
    }

    #[test]
    fn validation_digest_changes_with_content() {
        let a = json!({"format": CENSUS_FORMAT, "x": 1});
        let b = json!({"format": CENSUS_FORMAT, "x": 2});
        assert_ne!(census_digest(&a), census_digest(&b));
        let mut stamped = a.clone();
        stamped["document_digest"] = json!("anything");
        assert_eq!(census_digest(&a), census_digest(&stamped));
    }

    // --- Presentation-time clock (variable-rate sources) ---

    #[test]
    fn validation_parse_showinfo_reads_presentation_times() {
        let log = "\
[info] some unrelated line
[Parsed_showinfo_1 @ 0x55] n:   0 pts:   1024 pts_time:1.024 duration: 512
[Parsed_showinfo_1 @ 0x55] n:   1 pts:   1536 pts_time:1.536 duration: 512
[Parsed_showinfo_1 @ 0x55] n:   2 pts:   2560 pts_time:2.560 duration: 512
";
        let times = parse_showinfo_pts_ms(log).unwrap();
        assert_eq!(times.len(), 3);
        assert!(times[0].abs() < 1e-9, "first frame rebases to 0: {times:?}");
        assert!((times[1] - 512.0).abs() < 1e-6, "{times:?}");
        assert!((times[2] - 1536.0).abs() < 1e-6, "{times:?}");
    }

    #[test]
    fn validation_parse_showinfo_refuses_a_broken_clock() {
        // Non-increasing times are refused, never patched.
        let flat = "\
[Parsed_showinfo_1 @ 0x55] n:   0 pts: 0 pts_time:0.500
[Parsed_showinfo_1 @ 0x55] n:   1 pts: 0 pts_time:0.500
";
        assert!(parse_showinfo_pts_ms(flat).is_err());
        // An unparseable time token is refused.
        let garbage = "[Parsed_showinfo_1 @ 0x55] n: 0 pts_time:soon\n";
        assert!(parse_showinfo_pts_ms(garbage).is_err());
    }

    #[test]
    fn validation_step_events_timed_reads_durations_on_the_true_clock() {
        // A 6-sample excursion on a sparse (100 ms) clock lasts
        // 0.6 s of presentation time: too long for the 0.03..=0.5 s
        // band, so the timed path counts no event...
        let mut series = vec![0.10_f32; 300];
        for v in series.iter_mut().skip(100).take(6) {
            *v = 0.45;
        }
        let sparse: Vec<f64> = (0..300).map(|i| i as f64 * 0.1).collect();
        assert_eq!(step_events_timed(&series, &sparse).0, 0);
        // ...where the nominal path at a declared 60 fps sees a
        // 0.1 s excursion and counts it (the control: the defect).
        assert_eq!(step_events(&series, 60.0).0, 1);
        // The same excursion on a dense (10 ms) clock lasts
        // 0.06 s: inside the band on the true clock.
        let dense: Vec<f64> = (0..300).map(|i| i as f64 * 0.01).collect();
        assert_eq!(step_events_timed(&series, &dense).0, 1);
        // And on a constant 30 fps clock the timed path agrees
        // with the nominal path exactly.
        let uniform: Vec<f64> = (0..300).map(|i| i as f64 / 30.0).collect();
        assert_eq!(
            step_events_timed(&series, &uniform).0,
            step_events(&series, 30.0).0
        );
    }

    // --- Windows that end inside the clip ---

    /// (tag, rate filter, B-frames, container): the stream shapes
    /// the clock must hold on.
    const CLIPS: [(&str, &str, &str, &str); 7] = [
        ("cfr24", "fps=24000/1001", "2", "mp4"),
        ("cfr30", "fps=30", "0", "mp4"),
        ("cfr30-ms-clock", "fps=30000/1001", "2", "mkv"),
        ("cfr50", "fps=50", "3", "mp4"),
        ("cfr60", "fps=60", "2", "mp4"),
        ("cfr60-no-b", "fps=60", "0", "mkv"),
        // Two frames in three kept: gaps alternate 1/60 and 1/30 s.
        ("vfr", "fps=60,select='mod(n,3)'", "2", "mp4"),
    ];
    /// (start, seconds): three end inside a 12 s clip, two at or
    /// past its end.
    const WINDOWS: [(f64, f64); 5] = [
        (1.0, 2.0),
        (1.0, 2.01),
        (0.0, 2.0),
        (3.0, 17.0),
        (1.0, 600.0),
    ];

    fn window_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fathom-window-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A fresh scratch dir, as each tool call has.
    fn run_dir(dir: &Path, name: &str) -> PathBuf {
        let run = dir.join(name);
        std::fs::create_dir_all(&run).unwrap();
        run
    }

    fn window_clip(
        dir: &Path,
        (tag, rate, b_frames, container): (&str, &str, &str, &str),
    ) -> PathBuf {
        let path = dir.join(format!("{tag}.{container}"));
        let status = std::process::Command::new("ffmpeg")
            .args(["-y", "-v", "error", "-f", "lavfi", "-i"])
            .arg("testsrc2=s=128x128:r=120:d=12")
            .args(["-vf", rate, "-fps_mode", "passthrough", "-c:v", "libx264"])
            .args(["-enc_time_base", "1/90000"])
            .args([
                "-preset",
                "ultrafast",
                "-pix_fmt",
                "yuv420p",
                "-bf",
                b_frames,
            ])
            .arg(&path)
            .status()
            .expect("ffmpeg is the lane's sampler and must exist");
        assert!(status.success(), "{tag}: clip generation failed");
        path
    }

    /// A decoder that runs ffmpeg, then logs `extra` more times.
    fn decoder_logging_extra_times(dir: &Path, extra: &str) -> Config {
        decoder_script(
            dir,
            &format!("ffmpeg \"$@\" || exit 1\nprintf '{extra}' >&2\n"),
        )
    }

    /// A decoder that is ffmpeg, except on the face window (the one
    /// call that crops), where it runs `body`.
    fn decoder_failing_the_face_window(dir: &Path, body: &str) -> Config {
        decoder_script(
            dir,
            &format!("case \"$*\" in *crop=*) ;; *) exec ffmpeg \"$@\" ;; esac\n{body}\n"),
        )
    }

    fn decoder_script(dir: &Path, body: &str) -> Config {
        let text = dir.join("decoder.txt");
        let script = dir.join("decoder.sh");
        std::fs::write(&text, format!("#!/bin/sh\n{body}")).unwrap();
        // A child makes the executable: a file this process wrote can
        // still be open for writing in another test's fork (ETXTBSY).
        let status = std::process::Command::new("install")
            .args(["-m", "755"])
            .args([&text, &script])
            .status()
            .unwrap();
        assert!(status.success());
        let mut config = Config::from_toml_str("").unwrap();
        config.video.sampler_program = script;
        config
    }

    /// The whole census result and its face axis, over a 12 s clip.
    fn census_face(dir: &Path, config: &Config, run: &str) -> (Value, Value) {
        let media = dir.join(format!("{}.{}", CLIPS[4].0, CLIPS[4].3));
        if !media.exists() {
            window_clip(dir, CLIPS[4]);
        }
        let subject = subject_for_file_with_bound(&media, VIDEO_BYTES_MAX).unwrap();
        let mut config = config.clone();
        config.state_dir = dir.join(format!("state-{run}"));
        let out = run_census(
            &config,
            &media,
            &subject,
            90,
            &json!({}),
            &run_dir(dir, run),
        )
        .unwrap_or_else(|error| panic!("{}", error.message));
        let face = out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding.to_string().contains("\"anim_axis_face_track\""))
            .unwrap()
            .clone();
        (out, face)
    }

    #[test]
    fn validation_every_window_has_one_time_per_frame() {
        let dir = window_dir("matrix");
        let config = Config::from_toml_str("").unwrap();
        for clip in CLIPS {
            let media = window_clip(&dir, clip);
            // The whole clip, decoded with no window, is the schedule.
            let (_, schedule) = decode_gray_timed(
                &config,
                &media,
                &run_dir(&dir, clip.0),
                (16, 16),
                None,
                None,
            )
            .unwrap();
            for (start_s, seconds) in WINDOWS {
                let what = format!("{} {start_s}+{seconds}", clip.0);
                let scratch = run_dir(&dir, &what);
                let (frames, times) = decode_gray_timed(
                    &config,
                    &media,
                    &scratch,
                    (16, 16),
                    Some(start_s),
                    Some(seconds),
                )
                .unwrap_or_else(|error| panic!("{what}: {}", error.message));
                let (from, to) = (start_s * 1000.0, (start_s + seconds) * 1000.0);
                // 0.1 ms: ffmpeg logs rounded times.
                let inside: Vec<f64> = schedule
                    .iter()
                    .copied()
                    .filter(|t| *t >= from - 0.1 && *t < to - 0.1)
                    .collect();
                assert_eq!(frames.len(), times.len(), "{what}");
                assert_eq!(times.len(), inside.len(), "{what}");
                for (time, scheduled) in times.iter().zip(&inside) {
                    assert!(
                        (time - (scheduled - inside[0])).abs() < 0.1,
                        "{what}: {time}"
                    );
                }
            }
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_a_census_cap_inside_the_clip_is_a_truncation() {
        let dir = window_dir("census");
        let media = window_clip(&dir, CLIPS[4]);
        let subject = subject_for_file_with_bound(&media, VIDEO_BYTES_MAX).unwrap();
        let args = json!({});
        let mut config = Config::from_toml_str("").unwrap();
        config.state_dir = dir.join("state");
        let capped = run_census(
            &config,
            &media,
            &subject,
            10,
            &args,
            &run_dir(&dir, "capped"),
        );
        let capped = capped.unwrap_or_else(|error| panic!("{}", error.message));
        assert!(capped.to_string().contains("\"truncated\":true"));
        assert!(
            run_census(
                &config,
                &media,
                &subject,
                90,
                &args,
                &run_dir(&dir, "whole")
            )
            .is_ok()
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_a_frame_just_inside_the_end_is_kept() {
        let dir = window_dir("edge");
        // Frame 180 moves from 3 s to 0.2 ms before it.
        let edge = "fps=60,settb=1/90000,setpts='PTS-18*eq(N,180)'";
        let media = window_clip(&dir, ("edge", edge, "2", "mp4"));
        let config = Config::from_toml_str("").unwrap();
        let (frames, times) =
            decode_gray_timed(&config, &media, &dir, (16, 16), Some(1.0), Some(2.0)).unwrap();
        assert_eq!((frames.len(), times.len()), (121, 121));
        assert!((times[120] - 1999.8).abs() < 0.1, "{}", times[120]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_a_surplus_time_is_refused() {
        let dir = window_dir("surplus");
        let media = window_clip(&dir, CLIPS[4]);
        let config = decoder_logging_extra_times(
            &dir,
            "[Parsed_showinfo_2 @ 0x1] n: 999 pts: 1 pts_time:99.5\\n",
        );
        let error = decode_gray_timed(&config, &media, &dir, (16, 16), Some(1.0), Some(2.0))
            .err()
            .expect("121 times for 120 frames must be refused");
        assert!(
            error.message.contains("121 frame times for 120"),
            "{}",
            error.message
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_a_window_past_the_end_yields_no_frames() {
        let dir = window_dir("past");
        let media = window_clip(&dir, CLIPS[1]);
        let decoded = decode_gray_timed(
            &Config::from_toml_str("").unwrap(),
            &media,
            &dir,
            (16, 16),
            Some(60.0),
            Some(2.0),
        );
        if let Ok((frames, times)) = decoded {
            assert_eq!((frames.len(), times.len()), (0, 0));
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_a_readable_face_window_is_never_a_decode_failure() {
        let dir = window_dir("face-readable");
        let (_, face) = census_face(&dir, &Config::from_toml_str("").unwrap(), "plain");
        // The window was reached and decoded: its evidence says where.
        assert!(face.to_string().contains("window_start_s"), "{face}");
        assert!(!face.to_string().contains(FACE_DECODE_FAILED), "{face}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_a_failed_face_window_leaves_the_other_axes_alone() {
        let dir = window_dir("face-others");
        let plain = Config::from_toml_str("").unwrap();
        let broken = decoder_failing_the_face_window(&dir, "exit 1");
        let others = |out: &Value| -> Vec<Value> {
            let findings = out["findings"].as_array().unwrap();
            findings
                .iter()
                .filter(|finding| {
                    let text = finding.to_string();
                    text.contains("\"anim_axis_") && !text.contains("\"anim_axis_face_track\"")
                })
                .map(|finding| finding["facts"].clone())
                .collect()
        };
        let (good, _) = census_face(&dir, &plain, "plain");
        let (bad, face) = census_face(&dir, &broken, "broken");
        assert!(face.to_string().contains(FACE_DECODE_FAILED), "{face}");
        assert!(others(&good).len() >= 5 && others(&good).iter().all(Value::is_object));
        assert_eq!(others(&good), others(&bad));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_a_truncated_face_window_is_a_named_failure() {
        let dir = window_dir("face-truncated");
        // The same call, cut from 3.2 s to a few frames.
        let config = decoder_failing_the_face_window(
            &dir,
            "for a do shift; [ \"$a\" = 3.200 ] && a=0.050; set -- \"$@\" \"$a\"; done\nexec ffmpeg \"$@\"",
        );
        let (out, face) = census_face(&dir, &config, "run");
        let text = face.to_string();
        assert!(text.contains("\"verdict\":\"decode_failed\""), "{text}");
        assert!(text.contains("\"error_code\":\"truncated\""), "{text}");
        assert!(!text.contains("unobserved"), "{text}");
        // It is also listed among what the census does not know.
        assert!(
            out["unknowns"]
                .to_string()
                .contains("the face-window decode failed"),
            "{}",
            out["unknowns"]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_a_broken_face_window_clock_is_a_named_failure() {
        let dir = window_dir("face-clock");
        // What an output-side cut did: one frame time too many.
        let config = decoder_failing_the_face_window(
            &dir,
            "ffmpeg \"$@\" || exit 1\nprintf '[Parsed_showinfo_0 @ 0x0] n:0 pts:0 pts_time:9999 x\\n' >&2",
        );
        let (_, face) = census_face(&dir, &config, "run");
        let text = face.to_string();
        assert!(text.contains("\"verdict\":\"decode_failed\""), "{text}");
        assert!(
            text.contains("\"error_code\":\"unreadable_output\""),
            "{text}"
        );
        assert!(text.contains("refusing to guess the timeline"), "{text}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_raw_decoder_output_stays_out_of_the_census() {
        let dir = window_dir("face-crash");
        // $$ differs on every run, as ffmpeg's log addresses do.
        let config =
            decoder_failing_the_face_window(&dir, "echo \"[mov @ 0x$$] broken\" >&2; exit 1");
        let (_, first) = census_face(&dir, &config, "first");
        let (_, second) = census_face(&dir, &config, "second");
        let text = first.to_string();
        assert!(text.contains("\"verdict\":\"decode_failed\""), "{text}");
        assert!(!text.contains("0x"), "{text}");
        assert!(first["facts"].is_object());
        assert_eq!(first["facts"], second["facts"]);
        std::fs::remove_dir_all(&dir).ok();
    }
}
