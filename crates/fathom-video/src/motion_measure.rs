//! `measure_reference_motion` — the reference-motion measurement
//! instrument (`fathom-motion-measure/1`).
//!
//! `census_animation_techniques` classifies a video's techniques;
//! this tool measures the numbers an animator reproduces: true
//! cadence under capture duplication, per-region spacing, hold
//! structure (frozen vs living), oscillation period and damping,
//! and driver→secondary lag. Regions of interest are named by a
//! hand-authored `fathom-motion-roi/1` document, so a person picks
//! what to measure and the instrument measures it exactly the same
//! way every time. Nothing here knows any particular title.
//!
//! Method, stated once (every number in the output cites it):
//! - Frames are decoded once each with their presentation times
//!   (no constant-rate padding), so a variable-rate source is timed
//!   by its own clock; `cadence.timebase` says which clock was used.
//! - Frames are gray8 at an analysis scale. A frame identical to its
//!   predecessor (mean abs diff < `DUP_EPS`) is a duplicate. A run of
//!   duplicates up to `CAPTURE_DUP_RUN_MAX` container frames is
//!   capture cadence and is dropped; a longer run is an authored
//!   hold, and its end frame is kept as a sample so the hold carries
//!   its duration.
//! - Each region is tracked by SSD block matching against an anchor
//!   frame within `SEARCH_PX`, with parabolic sub-pixel refinement;
//!   the window follows the tracked content. When the match degrades
//!   the previous sample becomes the anchor; `reanchors` counts this
//!   per region. Matching error adds up across re-anchors, so a track
//!   with many of them is weaker evidence than one with none.
//!   Before a new anchor is installed, its base is verified
//!   against the first frame by normalised cross-correlation —
//!   invariant to the brightness offset and gain changes that
//!   degrade SSD — and when the origin content is still
//!   recognised, the verified position becomes the base
//!   (`anchor_corrections` counts these), so a stitch between
//!   anchors carries one match's error instead of an accumulated
//!   one. A region that re-anchored on most steps while
//!   travelling only a few pixels, with most anchors unverified,
//!   is labelled `reliability: unreliable`: its silences are not
//!   findings.
//! - With `include_track`, each region also returns its per-sample
//!   track — presentation time, the tracked window's 2D offset from
//!   the authored origin, the axis position, and whether the step
//!   arriving at that sample was frozen — plus a search diagnostic:
//!   how many steps won their match on the `SEARCH_PX` boundary, the
//!   signature of motion outrunning the search and clipping the
//!   track. That is the artefact a person overlays on the frames to
//!   verify the window followed the region.
//! - A region may name `basis: "small_target"` for a small,
//!   low-texture part — a bell, a tail tip — whose window mixes
//!   the part's own spring motion with the motion of what
//!   carries it. Whole-window matchers read the mixture's
//!   majority (on the Phase 12 bell window, SSD, NCC and
//!   gradient-NCC alike read the torso channel the window's rim
//!   and surround follow, not the bell's). The small-target
//!   basis tiles the window into a grid of sub-windows (three
//!   per axis once that axis reaches 24 px), tracks each by
//!   normalised correlation of gradient magnitude — the facet
//!   edges, rim and specular structure a smooth part still
//!   offers — on a stride-2 lattice, and reports the sub-window
//!   whose sustained motion (interdecile range of its axis
//!   positions) weighted by its mean match correlation is
//!   largest: the part's own channel, when the window contains
//!   it, is the largest coherent motion in the window. The
//!   region's `subwindow` output names the cell that spoke, so
//!   the choice is inspectable, and the anchor discipline
//!   (re-anchor on a degraded match, origin verification
//!   before an anchor is installed) is the SSD path's, read on
//!   the gradient representation. The selection is also
//!   certified, because a mixed window can hand the region a
//!   perfectly plausible track of the wrong channel: a winning
//!   cell that never locked is `target_not_found`, a track
//!   that locked and then spent 500 ms or more below the lock
//!   floor is `target_lost`, and a winner whose channel is the
//!   driver region's own channel point for point — while
//!   another sub-window carries a coherent channel of its
//!   own — is `carrier_ambiguous`. A refused region reports
//!   the verdict in its `reliability` and nulls the quantities
//!   the track would have carried (held fraction, period,
//!   coupling): a measurement that cannot certify its target
//!   does not report its quantities as measured. When no
//!   second channel exists, the winner's channel is the only
//!   one the window offers — a part riding its carrier
//!   exactly is that channel, and its reading (a coupling of
//!   1.0 included) stands. Held fractions, on every basis,
//!   are counted on every frame of the window: the sampler's
//!   repeated frames are held frames, not dropped steps.
//! - Oscillation: the mean-removed position on the region's axis,
//!   resampled to a uniform grid; autocorrelation decides
//!   periodicity, the period comes from extremum spacing (the
//!   autocorrelation peak when no damped swing is measurable), and
//!   damping from a span²-weighted least-squares log decrement over
//!   half-cycle spans.
//! - Lag: cross-correlation of secondary against driver position.
//! - Transition: travel = settled tail mean − first sample; onset and
//!   rise at 10 % / 90 % of travel, settle on entering ±5 % of travel
//!   for good, overshoot = peak excursion past the end value over
//!   travel. Face regions are ordered by onset (`face_order`).
//!
//! Limits of the method, stated rather than hidden: block matching
//! measures the region's content as a whole, so a region that mixes
//! a moving feature with a static background under-reads the
//! feature's travel; author regions tight on the feature. A hard cut
//! inside the measured range is refused, not averaged across.

use std::path::Path;

use serde_json::{Value, json};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{sha256_hex, subject_for_file_with_bound};
use fathom_core::limits::VIDEO_BYTES_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::animfeat::{CUT_EPS, DUP_EPS, GrayFrames, motion_series};

pub const MEASURE_SCHEMA: &str = "fathom-motion-measure/1";
pub const ROI_SCHEMA: &str = "fathom-motion-roi/1";

/// Identical-frame runs up to this many container frames are capture
/// cadence (a 120 Hz capture of 40–60 Hz content repeats 1–2
/// frames); longer runs are authored holds.
const CAPTURE_DUP_RUN_MAX: usize = 3;
/// Block-matching search radius, analysis pixels.
const SEARCH_PX: i64 = 8;
/// A step below this many analysis pixels is a held step.
const HOLD_PX: f64 = 0.25;
/// Regions per document, and region size bounds (analysis pixels).
const ROIS_MAX: usize = 16;
const ROI_EDGE_MIN: usize = 8;
const ROI_EDGE_MAX: usize = 96;
/// Total block-matching work budget, SAD pixel operations.
const SAD_OPS_MAX: u64 = 6_000_000_000;
/// Oscillation needs this many uniform samples and this much
/// normalised autocorrelation at the period peak.
const OSC_SAMPLES_MIN: usize = 16;
const OSC_PEAK_MIN: f64 = 0.3;
/// Damping uses peak-to-trough spans down to this size (analysis
/// px); smaller spans are dominated by sub-pixel tracking error.
const DAMPING_SPAN_MIN_PX: f64 = 2.0;
/// Lag search window, seconds.
const LAG_WINDOW_S: f64 = 0.5;
/// Transition timing: onset at this fraction of travel (and rise
/// ends at its complement), settled inside this fraction of travel,
/// end value from this tail fraction, and a move below this many
/// analysis pixels is no travel.
const ONSET_FRAC: f64 = 0.10;
const SETTLE_FRAC: f64 = 0.05;
const TAIL_FRAC: f64 = 0.10;
const TRAVEL_MIN_PX: f64 = 1.0;
/// Hold-run list cap in the output.
const HOLD_RUNS_LISTED_MAX: usize = 64;
/// Spacing histogram bin edges, analysis pixels per sample step.
const SPACING_EDGES: [f64; 6] = [0.25, 0.5, 1.0, 2.0, 4.0, 8.0];
/// Tool bounds: analysed seconds and analysis long edge (pixels).
const SECONDS_DEFAULT: f64 = 20.0;
const SECONDS_MAX: f64 = 120.0;
const EDGE_DEFAULT: usize = 480;
const EDGE_MAX: usize = 960;

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

// ----------------------------------------------------------------
// The ROI document.
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Role {
    Primary,
    Secondary,
    Face,
    Plane,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Axis {
    X,
    Y,
}

/// Which tracking basis a region is measured with.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Basis {
    /// Anchored SSD block match (the original basis).
    Ssd,
    /// Anchored gradient-correlation over a sub-window grid,
    /// for small low-texture parts whose window mixes motions.
    SmallTarget,
}

/// One region, in analysis pixels.
#[derive(Clone, Debug)]
pub struct Roi {
    pub name: String,
    pub role: Role,
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
    pub axis: Axis,
    pub basis: Basis,
}

#[derive(Clone, Debug)]
pub struct RoiDoc {
    pub rois: Vec<Roi>,
    pub driver: Option<String>,
}

fn field_usize(entry: &Value, key: &str, name: &str) -> Result<usize, FathomError> {
    entry[key]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| {
            invalid(format!(
                "roi '{name}': '{key}' must be a non-negative integer"
            ))
        })
}

fn parse_role(raw: Option<&str>, name: &str) -> Result<Role, FathomError> {
    match raw {
        Some("primary") => Ok(Role::Primary),
        Some("secondary") => Ok(Role::Secondary),
        Some("face") => Ok(Role::Face),
        Some("plane") => Ok(Role::Plane),
        _ => Err(invalid(format!(
            "roi '{name}': role must be primary | secondary | face | plane"
        ))),
    }
}

fn parse_axis(raw: Option<&str>, name: &str) -> Result<Axis, FathomError> {
    match raw {
        None | Some("y") => Ok(Axis::Y),
        Some("x") => Ok(Axis::X),
        _ => Err(invalid(format!("roi '{name}': axis must be x | y"))),
    }
}

fn parse_basis(raw: Option<&str>, name: &str) -> Result<Basis, FathomError> {
    match raw {
        None | Some("ssd") => Ok(Basis::Ssd),
        Some("small_target") => Ok(Basis::SmallTarget),
        _ => Err(invalid(format!(
            "roi '{name}': basis must be ssd | small_target"
        ))),
    }
}

/// Parse and bound-check a ROI document whose coordinates are in
/// source pixels, scaling them by `scale` onto a `width`×`height`
/// analysis frame. Every refusal names the region.
pub fn parse_roi_doc(
    doc: &Value,
    scale: f64,
    width: usize,
    height: usize,
) -> Result<RoiDoc, FathomError> {
    if doc["schema"].as_str() != Some(ROI_SCHEMA) {
        return Err(invalid(format!(
            "the ROI document's schema must be {ROI_SCHEMA}"
        )));
    }
    let entries = doc["rois"]
        .as_array()
        .ok_or_else(|| invalid("the ROI document needs a 'rois' array"))?;
    if entries.is_empty() || entries.len() > ROIS_MAX {
        return Err(invalid(format!(
            "the ROI document needs 1..={ROIS_MAX} regions"
        )));
    }
    let mut rois: Vec<Roi> = Vec::with_capacity(entries.len());
    for entry in entries {
        let roi = parse_roi(entry, scale, width, height)?;
        if rois.iter().any(|other| other.name == roi.name) {
            return Err(invalid(format!("roi '{}' is named twice", roi.name)));
        }
        rois.push(roi);
    }
    let driver = doc["driver"].as_str().map(str::to_string);
    if let Some(name) = &driver
        && !rois.iter().any(|roi| &roi.name == name)
    {
        return Err(invalid(format!("driver '{name}' names no region")));
    }
    Ok(RoiDoc { rois, driver })
}

fn parse_roi(entry: &Value, scale: f64, width: usize, height: usize) -> Result<Roi, FathomError> {
    let name = entry["name"]
        .as_str()
        .filter(|n| !n.is_empty() && n.len() <= 64)
        .ok_or_else(|| invalid("every roi needs a name of 1..=64 bytes"))?
        .to_string();
    let role = parse_role(entry["role"].as_str(), &name)?;
    let axis = parse_axis(entry["axis"].as_str(), &name)?;
    let basis = parse_basis(entry["basis"].as_str(), &name)?;
    let scaled = |key: &str| -> Result<usize, FathomError> {
        Ok((field_usize(entry, key, &name)? as f64 * scale).round() as usize)
    };
    let (x, y, w, h) = (scaled("x")?, scaled("y")?, scaled("w")?, scaled("h")?);
    if !(ROI_EDGE_MIN..=ROI_EDGE_MAX).contains(&w) || !(ROI_EDGE_MIN..=ROI_EDGE_MAX).contains(&h) {
        return Err(invalid(format!(
            "roi '{name}': size {w}x{h} at the analysis scale is outside \
             {ROI_EDGE_MIN}..={ROI_EDGE_MAX} pixels per edge"
        )));
    }
    let inside = x.checked_add(w).is_some_and(|right| right <= width)
        && y.checked_add(h).is_some_and(|bottom| bottom <= height);
    if !inside {
        return Err(invalid(format!(
            "roi '{name}' lies outside the {width}x{height} analysis frame"
        )));
    }
    Ok(Roi {
        name,
        role,
        x,
        y,
        w,
        h,
        axis,
        basis,
    })
}

// ----------------------------------------------------------------
// Cadence: which frames are samples.
// ----------------------------------------------------------------

/// Sample frames with their container index, and the cadence facts.
pub struct Samples {
    pub index: Vec<usize>,
    pub container_fps: f64,
    /// Per-container-frame presentation time (ms, first = 0) when the
    /// decoder reported it; `None` means the nominal rate is the clock.
    pub frame_ms: Option<Vec<f64>>,
    pub duplicate_frames: usize,
    pub capture_dup_runs: Vec<usize>,
    pub hold_runs_frames: Vec<usize>,
}

impl Samples {
    fn t_ms(&self, sample: usize) -> f64 {
        let frame = self.index[sample];
        match &self.frame_ms {
            Some(times) => times[frame],
            None => frame as f64 * 1000.0 / self.container_fps,
        }
    }

    /// Content frames per second: changing samples over the time not
    /// spent in authored holds. On a presentation-time clock this is
    /// the reciprocal median interval of the non-hold sample steps.
    pub fn effective_fps(&self, frames: usize) -> f64 {
        if self.frame_ms.is_some() {
            let mut steps: Vec<f64> = (1..self.index.len())
                .filter(|k| self.index[*k] - self.index[k - 1] <= CAPTURE_DUP_RUN_MAX + 1)
                .map(|k| self.t_ms(k) - self.t_ms(k - 1))
                .collect();
            if !steps.is_empty() {
                steps.sort_by(f64::total_cmp);
                return 1000.0 / steps[steps.len() / 2];
            }
        }
        let held: usize = self.hold_runs_frames.iter().sum();
        let moving_frames = frames.saturating_sub(held).max(1);
        let changes = self
            .index
            .len()
            .saturating_sub(self.hold_runs_frames.len())
            .max(1);
        changes as f64 * self.container_fps / moving_frames as f64
    }
}

/// Choose sample frames; refuse a hard cut inside the range. Times
/// come from `frame_ms` when given (one per frame, strictly
/// increasing), else from the nominal rate.
pub fn sample_frames_timed(
    frames: &GrayFrames,
    frame_ms: Option<&[f64]>,
) -> Result<Samples, FathomError> {
    if let Some(times) = frame_ms {
        if times.len() != frames.len() {
            return Err(invalid(format!(
                "{} frame times for {} frames; the timeline is truncated or padded",
                times.len(),
                frames.len()
            )));
        }
        if times.iter().any(|t| !t.is_finite()) || times.windows(2).any(|w| w[1] <= w[0]) {
            return Err(invalid(
                "frame times must be finite and strictly increasing",
            ));
        }
    }
    let diffs = motion_series(frames);
    if let Some(cut) = diffs.iter().position(|d| *d > CUT_EPS) {
        return Err(invalid(format!(
            "a hard cut lies inside the measured range (between frames {cut} and {}); \
             measure each shot as its own range",
            cut + 1
        )));
    }
    let mut samples = Samples {
        index: vec![0],
        container_fps: frames.fps,
        frame_ms: frame_ms.map(<[f64]>::to_vec),
        duplicate_frames: 0,
        capture_dup_runs: Vec::new(),
        hold_runs_frames: Vec::new(),
    };
    let mut run = 0_usize;
    for (step, diff) in diffs.iter().enumerate() {
        let frame = step + 1;
        if *diff < DUP_EPS {
            run += 1;
            samples.duplicate_frames += 1;
            continue;
        }
        close_run(&mut samples, run, frame - 1);
        run = 0;
        samples.index.push(frame);
    }
    close_run(&mut samples, run, frames.len().saturating_sub(1));
    Ok(samples)
}

fn close_run(samples: &mut Samples, run: usize, last_frame: usize) {
    if run == 0 {
        return;
    }
    if run + 1 > CAPTURE_DUP_RUN_MAX {
        // An authored hold: keep its end frame so it carries time.
        samples.hold_runs_frames.push(run + 1);
        if samples.index.last() != Some(&last_frame) {
            samples.index.push(last_frame);
        }
    } else {
        samples.capture_dup_runs.push(run);
    }
}

// ----------------------------------------------------------------
// Tracking.
// ----------------------------------------------------------------

/// Re-anchor when the best match's mean squared error per pixel
/// exceeds this (gray levels squared): the feature has changed too
/// much for the anchor template to stand for it.
const REANCHOR_MSE: f64 = 64.0;

/// A re-anchor's base is verified against the first frame when the
/// origin window still correlates with the anchor frame at this
/// normalised cross-correlation or better. Calibrated on the
/// near-still defect of record: there the origin template's best
/// correlation stayed at or above 0.7 on every sample (median 0.80)
/// while raw SSD against the first frame sat in the thousands — the
/// light had changed, not the content.
const ORIGIN_CORR_MIN: f64 = 0.7;

/// Re-anchor a gradient-basis tenure when its best lattice
/// correlation falls below this. Calibrated on the material the
/// basis exists for (the Phase 12 bell): the bell band's
/// gradient template at its true displacement correlated 0.81
/// or better on every sampled frame, while the same template
/// held at zero displacement — the carrier lock the basis must
/// not settle into — sat at a 0.44 median. 0.55 sits between.
const GRAD_REANCHOR_CORR: f64 = 0.55;

/// The gradient lattice stride: template and candidate windows
/// are sampled every second pixel on both axes.
const GRAD_STRIDE: usize = 2;

/// A small-target axis at least this long is tiled into three
/// sub-windows; a shorter axis stays whole — the window is
/// already sub-window sized.
const GRID_AXIS_MIN: usize = 24;

/// The reliability label's terms: a track that re-anchored on more
/// than this share of its steps, travelled less than this many axis
/// pixels, and had most of its anchors go unverified is labelled
/// unreliable.
const UNRELIABLE_REANCHOR_SHARE: f64 = 0.5;
const UNRELIABLE_TRAVEL_MAX_PX: f64 = 8.0;

/// Target certification (small-target basis). A region is only
/// ever refused on evidence about its own track, never on the
/// value the track reports: a certified track whose coupling
/// ratio is 1.0 is a measurement, and an uncertified target is
/// refused by name whatever it would have said. Calibrated on
/// the C-05 control scenes (the Phase 12 bell re-rendered with
/// only the bell changed), measured through this code: carrier
/// sub-windows sit within 0.13 of the driver channel's spread
/// (rms of the position difference), the part's own channel at
/// 0.49; a lost target's below-floor stretch ran 2033 ms
/// against a 17 ms single-step dip on an absent target's
/// carrier track; the alternative channels in the refused
/// regimes sustained 5.2 px or more of travel at correlations
/// of 0.85 and better.
/// Two channels are the same channel when their positions
/// differ by at most this share of the reference's spread,
/// and never on less than CHANNEL_MATCH_RMS_FLOOR_PX: two
/// tracks of one rigid channel disagree by matcher bias
/// alone (at most 0.65 px rms across the sub-windows of the
/// C-05 scenes), while the alternative channels in the
/// refused regimes sit 1.9 px and more from the winner.
const CHANNEL_MATCH_RMS_FRAC: f64 = 0.25;
const CHANNEL_MATCH_RMS_FLOOR_PX: f64 = 1.0;
/// A winning channel whose spread also matches the driver's
/// within this ratio band is the driver's channel in size as
/// well as in shape.
const CARRIER_STD_RATIO_MIN: f64 = 0.8;
const CARRIER_STD_RATIO_MAX: f64 = 1.25;
/// An alternative channel must sustain at least this much
/// travel (and at least ALT_RANGE_FRAC of the winner's) to
/// count as a channel at all, not texture noise.
const ALT_RANGE_FLOOR_PX: f64 = 2.0;
const ALT_RANGE_FRAC: f64 = 0.2;
/// A below-floor stretch at least this long is a loss, not a
/// wobble, when the track was locked before it.
const LOST_MIN_MS: f64 = 500.0;
/// The lost test reads a stretch's density below the floor,
/// not an unbroken run: on incoherent content the best of the
/// search's candidate displacements spikes above the floor
/// every few steps (the winner's curse), fragmenting any run,
/// while the stretch as a whole stays lost. The C-05 hidden
/// stretch is 100% below the floor; an incoherent cover runs
/// about five steps in six below it.
const LOST_BELOW_SHARE: f64 = 0.8;
/// The lock before a loss must span at least this many steps.
const LOST_LOCK_MIN_STEPS: usize = 10;

/// Sum of squared differences between the window at (ax, ay) in
/// frame `a` and the window displaced by (dx, dy) in frame `b`.
/// Squared (not absolute) so the cost is locally quadratic and the
/// parabolic sub-pixel fit is unbiased.
#[allow(clippy::too_many_arguments)]
fn ssd(
    frames: &GrayFrames,
    a: usize,
    b: usize,
    roi: &Roi,
    ax: i64,
    ay: i64,
    dx: i64,
    dy: i64,
) -> u64 {
    let (fa, fb) = (frames.frame(a), frames.frame(b));
    let (w, h) = (frames.width as i64, frames.height as i64);
    let mut total = 0_u64;
    for row in 0..roi.h as i64 {
        for col in 0..roi.w as i64 {
            let (xa, ya) = ((ax + col).clamp(0, w - 1), (ay + row).clamp(0, h - 1));
            let (xb, yb) = (
                (ax + col + dx).clamp(0, w - 1),
                (ay + row + dy).clamp(0, h - 1),
            );
            let d = u64::from(fa[(ya * w + xa) as usize].abs_diff(fb[(yb * w + xb) as usize]));
            total += d * d;
        }
    }
    total
}

/// Mean absolute difference of the window between two frames, no
/// displacement: the frozen-vs-living test.
fn window_mad(frames: &GrayFrames, a: usize, b: usize, roi: &Roi, ax: i64, ay: i64) -> f64 {
    let (fa, fb) = (frames.frame(a), frames.frame(b));
    let (w, h) = (frames.width as i64, frames.height as i64);
    let mut total = 0_u64;
    for row in 0..roi.h as i64 {
        for col in 0..roi.w as i64 {
            let (x, y) = ((ax + col).clamp(0, w - 1), (ay + row).clamp(0, h - 1));
            let i = (y * w + x) as usize;
            total += u64::from(fa[i].abs_diff(fb[i]));
        }
    }
    total as f64 / (roi.w * roi.h) as f64
}

/// Parabolic vertex offset in -0.5..=0.5 from three samples.
fn parabola(left: f64, mid: f64, right: f64) -> f64 {
    let denom = left - 2.0 * mid + right;
    if denom.abs() < f64::EPSILON {
        return 0.0;
    }
    (0.5 * (left - right) / denom).clamp(-0.5, 0.5)
}

/// Best displacement of the anchor window (anchor frame `a` at
/// (ax, ay)) in frame `b`, searched within `SEARCH_PX` of `centre`,
/// refined to sub-pixel. Returns (dx, dy, mse at the best integer,
/// whether the best integer sits on the search boundary — the match
/// wanted to look further than the radius allows).
fn match_from_anchor(
    frames: &GrayFrames,
    a: usize,
    b: usize,
    roi: &Roi,
    (ax, ay): (i64, i64),
    centre: (i64, i64),
) -> (f64, f64, f64, bool) {
    let mut best = (centre.0, centre.1, u64::MAX);
    for dy in centre.1 - SEARCH_PX..=centre.1 + SEARCH_PX {
        for dx in centre.0 - SEARCH_PX..=centre.0 + SEARCH_PX {
            let cost = ssd(frames, a, b, roi, ax, ay, dx, dy);
            // Ties break toward the centre, then scan order.
            let closer = (dx - centre.0).abs() + (dy - centre.1).abs()
                < (best.0 - centre.0).abs() + (best.1 - centre.1).abs();
            if cost < best.2 || (cost == best.2 && closer) {
                best = (dx, dy, cost);
            }
        }
    }
    let at = |dx: i64, dy: i64| ssd(frames, a, b, roi, ax, ay, dx, dy) as f64;
    let (bx, by, cost) = best;
    let mid = cost as f64;
    let fx = parabola(at(bx - 1, by), mid, at(bx + 1, by));
    let fy = parabola(at(bx, by - 1), mid, at(bx, by + 1));
    let boundary = (bx - centre.0).abs() == SEARCH_PX || (by - centre.1).abs() == SEARCH_PX;
    (
        bx as f64 + fx,
        by as f64 + fy,
        mid / (roi.w * roi.h) as f64,
        boundary,
    )
}

/// Normalised cross-correlation between the window at (ax, ay)
/// in frame `a` and the window displaced by (dx, dy) in frame `b`:
/// the Pearson correlation of the two windows' pixels. Invariant to
/// a global brightness offset and gain, so it still recognises
/// content after the light has changed — the change that defeats
/// SSD and forces re-anchors. A flat window correlates with nothing
/// and reports 0.
fn window_ncc(
    frames: &GrayFrames,
    a: usize,
    b: usize,
    roi: &Roi,
    ax: i64,
    ay: i64,
    d: (i64, i64),
) -> f64 {
    let (dx, dy) = d;
    let (fa, fb) = (frames.frame(a), frames.frame(b));
    let (w, h) = (frames.width as i64, frames.height as i64);
    let at = |f: &[u8], x: i64, y: i64| -> f64 {
        let (cx, cy) = (x.clamp(0, w - 1), y.clamp(0, h - 1));
        f64::from(f[(cy * w + cx) as usize])
    };
    let n = (roi.w * roi.h) as f64;
    let (mut sa, mut sb) = (0.0_f64, 0.0_f64);
    for row in 0..roi.h as i64 {
        for col in 0..roi.w as i64 {
            sa += at(fa, ax + col, ay + row);
            sb += at(fb, ax + col + dx, ay + row + dy);
        }
    }
    let (ma, mb) = (sa / n, sb / n);
    let (mut num, mut da, mut db) = (0.0_f64, 0.0_f64, 0.0_f64);
    for row in 0..roi.h as i64 {
        for col in 0..roi.w as i64 {
            let va = at(fa, ax + col, ay + row) - ma;
            let vb = at(fb, ax + col + dx, ay + row + dy) - mb;
            num += va * vb;
            da += va * va;
            db += vb * vb;
        }
    }
    let den = (da * db).sqrt();
    if den <= f64::EPSILON { 0.0 } else { num / den }
}

/// Where the origin window's content (frame `origin` at the
/// region's authored position) sits in frame `b`, searched within
/// `SEARCH_PX` of `centre` by normalised cross-correlation and
/// refined to sub-pixel. Returns (dx, dy, correlation at the best
/// integer displacement).
fn match_origin(
    frames: &GrayFrames,
    origin: usize,
    b: usize,
    roi: &Roi,
    centre: (i64, i64),
) -> (f64, f64, f64) {
    let (ax, ay) = (roi.x as i64, roi.y as i64);
    let mut best = (centre.0, centre.1, f64::NEG_INFINITY);
    for dy in centre.1 - SEARCH_PX..=centre.1 + SEARCH_PX {
        for dx in centre.0 - SEARCH_PX..=centre.0 + SEARCH_PX {
            let c = window_ncc(frames, origin, b, roi, ax, ay, (dx, dy));
            // Ties break toward the centre, then scan order.
            let closer = (dx - centre.0).abs() + (dy - centre.1).abs()
                < (best.0 - centre.0).abs() + (best.1 - centre.1).abs();
            if c > best.2 || (c == best.2 && closer) {
                best = (dx, dy, c);
            }
        }
    }
    let at = |dx: i64, dy: i64| window_ncc(frames, origin, b, roi, ax, ay, (dx, dy));
    let (bx, by, corr) = best;
    let fx = parabola(at(bx - 1, by), corr, at(bx + 1, by));
    let fy = parabola(at(bx, by - 1), corr, at(bx, by + 1));
    (bx as f64 + fx, by as f64 + fy, corr)
}

/// Gradient magnitude (L1 Sobel) at one pixel, neighbours
/// clamped to the frame edge like every other sampler here.
fn grad_at(f: &[u8], w: i64, h: i64, x: i64, y: i64) -> f64 {
    let px = |xx: i64, yy: i64| -> f64 {
        let (cx, cy) = (xx.clamp(0, w - 1), yy.clamp(0, h - 1));
        f64::from(f[(cy * w + cx) as usize])
    };
    (px(x + 1, y) - px(x - 1, y)).abs() + (px(x, y + 1) - px(x, y - 1)).abs()
}

/// How many lattice samples a window of this size carries.
fn lattice_len(roi: &Roi) -> usize {
    roi.h.div_ceil(GRAD_STRIDE) * roi.w.div_ceil(GRAD_STRIDE)
}

/// The template side of a gradient match: the anchor window's
/// gradient-magnitude lattice, mean-centred, with its norm.
/// Gradient magnitude is what a smooth shiny part still offers
/// a matcher — facet edges, the rim, the specular stripe —
/// where raw gray levels are flat facets that SSD and plain
/// NCC slide across.
struct GradTemplate {
    centred: Vec<f64>,
    norm: f64,
}

fn grad_template(frames: &GrayFrames, fi: usize, roi: &Roi, ax: i64, ay: i64) -> GradTemplate {
    let f = frames.frame(fi);
    let (fw, fh) = (frames.width as i64, frames.height as i64);
    let mut raw = Vec::with_capacity(lattice_len(roi));
    let mut row = 0;
    while row < roi.h {
        let mut col = 0;
        while col < roi.w {
            raw.push(grad_at(f, fw, fh, ax + col as i64, ay + row as i64));
            col += GRAD_STRIDE;
        }
        row += GRAD_STRIDE;
    }
    let mean = raw.iter().sum::<f64>() / raw.len() as f64;
    let centred: Vec<f64> = raw.iter().map(|v| v - mean).collect();
    let norm = centred.iter().map(|v| v * v).sum::<f64>().sqrt();
    GradTemplate { centred, norm }
}

/// A rectangle of gradient magnitudes from one frame: the
/// candidate side of one gradient match, computed once per
/// match so its (2·SEARCH_PX+1)² candidate evaluations read
/// values instead of recomputing gradients per candidate.
struct GradField {
    origin: (i64, i64),
    w: usize,
    vals: Vec<f64>,
}

fn grad_field(frames: &GrayFrames, fi: usize, origin: (i64, i64), w: usize, h: usize) -> GradField {
    let f = frames.frame(fi);
    let (fw, fh) = (frames.width as i64, frames.height as i64);
    let mut vals = Vec::with_capacity(w * h);
    for row in 0..h as i64 {
        for col in 0..w as i64 {
            vals.push(grad_at(f, fw, fh, origin.0 + col, origin.1 + row));
        }
    }
    GradField { origin, w, vals }
}

/// The lattice samples of the window whose top-left sits at
/// frame position (x, y), read from a gradient field.
fn lattice_from_field(field: &GradField, roi: &Roi, x: i64, y: i64) -> Vec<f64> {
    let mut vals = Vec::with_capacity(lattice_len(roi));
    let mut row = 0;
    while row < roi.h {
        let mut col = 0;
        while col < roi.w {
            let fx = (x + col as i64 - field.origin.0) as usize;
            let fy = (y + row as i64 - field.origin.1) as usize;
            vals.push(field.vals[fy * field.w + fx]);
            col += GRAD_STRIDE;
        }
        row += GRAD_STRIDE;
    }
    vals
}

/// Pearson correlation of a centred template lattice against a
/// raw candidate lattice. A flat side correlates with nothing
/// and reports 0.
fn lattice_corr(tmpl: &GradTemplate, cand: &[f64]) -> f64 {
    let mean = cand.iter().sum::<f64>() / cand.len() as f64;
    let (mut num, mut dc) = (0.0_f64, 0.0_f64);
    for (t, c) in tmpl.centred.iter().zip(cand) {
        let v = c - mean;
        num += t * v;
        dc += v * v;
    }
    let den = tmpl.norm * dc.sqrt();
    if den <= f64::EPSILON { 0.0 } else { num / den }
}

/// Best displacement of the anchor window (anchor frame `a` at
/// (ax, ay)) in frame `b`, searched within `SEARCH_PX` of
/// `centre` by gradient-lattice correlation and refined to
/// sub-pixel. Returns (dx, dy, correlation at the best integer,
/// whether the best integer sits on the search boundary).
/// `match_from_anchor` on the gradient representation.
fn match_grad(
    frames: &GrayFrames,
    a: usize,
    b: usize,
    roi: &Roi,
    (ax, ay): (i64, i64),
    centre: (i64, i64),
) -> (f64, f64, f64, bool) {
    let tmpl = grad_template(frames, a, roi, ax, ay);
    // One gradient field covers every candidate window: the
    // anchor window displaced anywhere within centre ± SEARCH_PX,
    // plus the one-pixel ring the parabolic refinement reads.
    let origin = (ax + centre.0 - SEARCH_PX - 1, ay + centre.1 - SEARCH_PX - 1);
    let field = grad_field(
        frames,
        b,
        origin,
        roi.w + 2 * (SEARCH_PX as usize) + 2,
        roi.h + 2 * (SEARCH_PX as usize) + 2,
    );
    let corr_at = |dx: i64, dy: i64| {
        let cand = lattice_from_field(&field, roi, ax + dx, ay + dy);
        lattice_corr(&tmpl, &cand)
    };
    let mut best = (centre.0, centre.1, f64::NEG_INFINITY);
    for dy in centre.1 - SEARCH_PX..=centre.1 + SEARCH_PX {
        for dx in centre.0 - SEARCH_PX..=centre.0 + SEARCH_PX {
            let c = corr_at(dx, dy);
            // Ties break toward the centre, then scan order.
            let closer = (dx - centre.0).abs() + (dy - centre.1).abs()
                < (best.0 - centre.0).abs() + (best.1 - centre.1).abs();
            if c > best.2 || (c == best.2 && closer) {
                best = (dx, dy, c);
            }
        }
    }
    let (bx, by, corr) = best;
    let fx = parabola(corr_at(bx - 1, by), corr, corr_at(bx + 1, by));
    let fy = parabola(corr_at(bx, by - 1), corr, corr_at(bx, by + 1));
    let boundary = (bx - centre.0).abs() == SEARCH_PX || (by - centre.1).abs() == SEARCH_PX;
    (bx as f64 + fx, by as f64 + fy, corr, boundary)
}

/// Where the origin window's gradient content (frame `origin`
/// at the region's authored position) sits in frame `b`:
/// `match_origin` on the gradient lattice. The small-target
/// basis verifies anchors with it — a small part's gray window
/// can be two near-flat facets while its gradient window is
/// structured, so verification reads the representation the
/// tracker matches.
fn match_origin_grad(
    frames: &GrayFrames,
    origin: usize,
    b: usize,
    roi: &Roi,
    centre: (i64, i64),
) -> (f64, f64, f64) {
    let (dx, dy, corr, _) =
        match_grad(frames, origin, b, roi, (roi.x as i64, roi.y as i64), centre);
    (dx, dy, corr)
}

/// One region's measured track over the samples: per-sample axis
/// positions and 2D window offsets (analysis px, relative to the
/// start), per-step frozen flags, and the search diagnostic (steps
/// whose winning match sat on the search boundary, and the largest
/// single-step displacement).
struct TrackData {
    positions: Vec<f64>,
    offsets: Vec<(f64, f64)>,
    frozen: Vec<bool>,
    boundary_steps: usize,
    max_step_px: f64,
    reanchors: usize,
    anchor_corrections: usize,
    /// The grid cell that spoke for a small-target region:
    /// (column, row) into its sub-window grid. `None` on the
    /// SSD basis.
    subwindow: Option<(usize, usize)>,
    /// Gradient basis only: the winning match correlation of
    /// every step, in step order. Empty on the SSD basis.
    step_corrs: Vec<f64>,
    /// Gradient basis only: every re-anchor as (step index,
    /// verified against the first frame). Empty on the SSD basis.
    reanchor_events: Vec<(usize, bool)>,
    /// Small-target basis only: the winning sub-window's mean
    /// match correlation (the selection's coherence term).
    mean_corr: Option<f64>,
    /// Small-target basis only: the channel census' finding —
    /// the strongest sub-window, other than the winner, that
    /// carries a coherent channel of its own (locked at the
    /// re-anchor floor or better, sustained travel, positions
    /// apart from the winner's channel), as (mean correlation,
    /// sustained range). `None` when the window holds no second
    /// channel: the winner's channel is then the only one the
    /// window offers, which is what certifies a part that rides
    /// its carrier exactly.
    distinct_alt: Option<(f64, f64)>,
}

/// One sub-window's track in a small-target census.
struct CellTrack {
    positions: Vec<f64>,
    mean_corr: f64,
    range: f64,
}

/// Spread (standard deviation) of a position series.
fn std_dev(positions: &[f64]) -> f64 {
    if positions.is_empty() {
        return 0.0;
    }
    let n = positions.len() as f64;
    let mean = positions.iter().sum::<f64>() / n;
    (positions.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / n).sqrt()
}

/// Root-mean-square difference of two position series over
/// their shared length.
fn rms_diff(a: &[f64], b: &[f64]) -> f64 {
    let n = a.len().min(b.len());
    if n == 0 {
        return 0.0;
    }
    (a[..n]
        .iter()
        .zip(&b[..n])
        .map(|(x, y)| (x - y) * (x - y))
        .sum::<f64>()
        / n as f64)
        .sqrt()
}

/// Track one region over the samples. Each sample is matched
/// against an anchor frame (no step-to-step error accumulation);
/// the anchor moves forward when the match degrades.
fn track(frames: &GrayFrames, samples: &Samples, roi: &Roi) -> TrackData {
    let mut anchor = (
        samples.index[0],
        (roi.x as i64, roi.y as i64),
        (0.0_f64, 0.0_f64),
    );
    let mut last = (0.0_f64, 0.0_f64);
    let mut positions = vec![0.0];
    let mut offsets = vec![(0.0, 0.0)];
    let mut frozen = Vec::with_capacity(samples.index.len());
    let mut boundary_steps = 0_usize;
    let mut max_step_px = 0.0_f64;
    let mut reanchors = 0_usize;
    let mut anchor_corrections = 0_usize;
    for pair in samples.index.windows(2) {
        let (frame_a, pos_a, base) = anchor;
        let centre = (
            (last.0 - base.0).round() as i64,
            (last.1 - base.1).round() as i64,
        );
        let (mut dx, mut dy, mse, mut boundary) =
            match_from_anchor(frames, frame_a, pair[1], roi, pos_a, centre);
        if mse > REANCHOR_MSE && frame_a != pair[0] {
            let at = (
                roi.x as i64 + last.0.round() as i64,
                roi.y as i64 + last.1.round() as i64,
            );
            // The window sits on whole pixels; the running total must
            // keep its fraction, or each re-anchor drops it.
            let mut base = last;
            // Verify the new anchor's base against the first frame
            // before the anchor is installed. SSD anchors chase
            // appearance, so on a near-still region every anchor's
            // base is read by a different, light-shifted ruler, and
            // the stitches between tenures carry errors as large as
            // the motion itself. Cross-correlation against the
            // origin window is blind to the light change; when it
            // still recognises the content, its position is the
            // base, and the stitch carries one match's error instead
            // of an accumulated one.
            let (gx, gy, corr) = match_origin(
                frames,
                samples.index[0],
                pair[0],
                roi,
                (last.0.round() as i64, last.1.round() as i64),
            );
            if corr >= ORIGIN_CORR_MIN {
                base = (gx, gy);
                anchor_corrections += 1;
            }
            anchor = (pair[0], at, base);
            let (rx, ry, _, rb) = match_from_anchor(frames, pair[0], pair[1], roi, at, (0, 0));
            (dx, dy) = (rx, ry);
            boundary = rb;
            reanchors += 1;
        }
        if boundary {
            boundary_steps += 1;
        }
        let base = anchor.2;
        let prev = last;
        last = (base.0 + dx, base.1 + dy);
        max_step_px =
            max_step_px.max(((last.0 - prev.0).powi(2) + (last.1 - prev.1).powi(2)).sqrt());
        positions.push(match roi.axis {
            Axis::X => last.0,
            Axis::Y => last.1,
        });
        offsets.push(last);
        let here = (
            roi.x as i64 + last.0.round() as i64,
            roi.y as i64 + last.1.round() as i64,
        );
        frozen.push(window_mad(frames, pair[0], pair[1], roi, here.0, here.1) < f64::from(DUP_EPS));
    }
    TrackData {
        positions,
        offsets,
        frozen,
        boundary_steps,
        max_step_px,
        reanchors,
        anchor_corrections,
        subwindow: None,
        step_corrs: Vec::new(),
        reanchor_events: Vec::new(),
        mean_corr: None,
        distinct_alt: None,
    }
}

/// Track one sub-window with the gradient basis: `track`'s
/// anchor discipline read on gradient-lattice correlation.
/// Returns the track and the mean best-match correlation over
/// its steps (the selection statistic's coherence term).
fn track_grad(frames: &GrayFrames, samples: &Samples, roi: &Roi) -> (TrackData, f64) {
    let mut anchor = (
        samples.index[0],
        (roi.x as i64, roi.y as i64),
        (0.0_f64, 0.0_f64),
    );
    let mut last = (0.0_f64, 0.0_f64);
    let mut positions = vec![0.0];
    let mut offsets = vec![(0.0, 0.0)];
    let mut frozen = Vec::with_capacity(samples.index.len());
    let mut boundary_steps = 0_usize;
    let mut max_step_px = 0.0_f64;
    let mut reanchors = 0_usize;
    let mut anchor_corrections = 0_usize;
    let mut corr_total = 0.0_f64;
    let mut step_corrs: Vec<f64> = Vec::with_capacity(samples.index.len().saturating_sub(1));
    let mut reanchor_events: Vec<(usize, bool)> = Vec::new();
    for pair in samples.index.windows(2) {
        let (frame_a, pos_a, base) = anchor;
        let centre = (
            (last.0 - base.0).round() as i64,
            (last.1 - base.1).round() as i64,
        );
        let (mut dx, mut dy, corr, mut boundary) =
            match_grad(frames, frame_a, pair[1], roi, pos_a, centre);
        corr_total += corr;
        step_corrs.push(corr);
        if corr < GRAD_REANCHOR_CORR && frame_a != pair[0] {
            let at = (
                roi.x as i64 + last.0.round() as i64,
                roi.y as i64 + last.1.round() as i64,
            );
            // The window sits on whole pixels; the running total
            // must keep its fraction, or each re-anchor drops it.
            let mut base = last;
            // Verify the new anchor's base against the first
            // frame before the anchor is installed, on the
            // gradient representation (see match_origin_grad).
            let (gx, gy, vcorr) = match_origin_grad(
                frames,
                samples.index[0],
                pair[0],
                roi,
                (last.0.round() as i64, last.1.round() as i64),
            );
            let verified = vcorr >= ORIGIN_CORR_MIN;
            if verified {
                base = (gx, gy);
                anchor_corrections += 1;
            }
            reanchor_events.push((step_corrs.len() - 1, verified));
            anchor = (pair[0], at, base);
            let (rx, ry, _, rb) = match_grad(frames, pair[0], pair[1], roi, at, (0, 0));
            (dx, dy) = (rx, ry);
            boundary = rb;
            reanchors += 1;
        }
        if boundary {
            boundary_steps += 1;
        }
        let base = anchor.2;
        let prev = last;
        last = (base.0 + dx, base.1 + dy);
        max_step_px =
            max_step_px.max(((last.0 - prev.0).powi(2) + (last.1 - prev.1).powi(2)).sqrt());
        positions.push(match roi.axis {
            Axis::X => last.0,
            Axis::Y => last.1,
        });
        offsets.push(last);
        let here = (
            roi.x as i64 + last.0.round() as i64,
            roi.y as i64 + last.1.round() as i64,
        );
        frozen.push(window_mad(frames, pair[0], pair[1], roi, here.0, here.1) < f64::from(DUP_EPS));
    }
    let steps = samples.index.len().saturating_sub(1);
    let mean_corr = if steps == 0 {
        0.0
    } else {
        corr_total / steps as f64
    };
    (
        TrackData {
            positions,
            offsets,
            frozen,
            boundary_steps,
            max_step_px,
            reanchors,
            anchor_corrections,
            subwindow: None,
            step_corrs,
            reanchor_events,
            mean_corr: None,
            distinct_alt: None,
        },
        mean_corr,
    )
}

/// Split `len` into `parts` consecutive spans whose sizes
/// differ by at most one (the first `len % parts` spans take
/// the extra pixel): one axis of the sub-window grid's tiling.
fn split_span(len: usize, parts: usize) -> Vec<(usize, usize)> {
    let (base, rem) = (len / parts, len % parts);
    let mut spans = Vec::with_capacity(parts);
    let mut at = 0;
    for i in 0..parts {
        let size = base + usize::from(i < rem);
        spans.push((at, size));
        at += size;
    }
    spans
}

/// The sustained travel of a track: the 90th minus the 10th
/// percentile of its axis positions (percentile index =
/// q·(n−1), rounded). A plain max−min range is inflated by the
/// few samples where a slipping match jumped; the interdecile
/// range prices the motion the track actually sustained.
fn robust_range(positions: &[f64]) -> f64 {
    if positions.len() < 2 {
        return 0.0;
    }
    let mut sorted = positions.to_vec();
    sorted.sort_by(f64::total_cmp);
    let q =
        |p: f64| sorted[((p * (sorted.len() - 1) as f64).round() as usize).min(sorted.len() - 1)];
    q(0.9) - q(0.1)
}

/// Track a small-target region. The window is tiled into a
/// grid of sub-windows, each tracked with the gradient basis,
/// and the region's track is the sub-window whose sustained
/// travel weighted by its mean match correlation is largest.
/// The weighting is the selection's honesty: on the Phase 12
/// bell window the part's band and a slipping mixture cell
/// carried near-equal sustained travel (17.6 vs 17.5 px), and
/// only the coherence term (mean correlation 0.92 vs 0.81)
/// separates the part's channel from the mixture's. Ties break
/// in scan order (top-left first), so the choice is
/// deterministic.
fn track_small_target(frames: &GrayFrames, samples: &Samples, roi: &Roi) -> TrackData {
    let cols = if roi.w >= GRID_AXIS_MIN { 3 } else { 1 };
    let rows = if roi.h >= GRID_AXIS_MIN { 3 } else { 1 };
    let mut best: Option<(f64, TrackData)> = None;
    let mut census: Vec<CellTrack> = Vec::new();
    for (ri, (oy, sh)) in split_span(roi.h, rows).into_iter().enumerate() {
        for (ci, (ox, sw)) in split_span(roi.w, cols).into_iter().enumerate() {
            let sub = Roi {
                name: roi.name.clone(),
                role: roi.role,
                x: roi.x + ox,
                y: roi.y + oy,
                w: sw,
                h: sh,
                axis: roi.axis,
                basis: Basis::SmallTarget,
            };
            let (mut td, mean_corr) = track_grad(frames, samples, &sub);
            let score = robust_range(&td.positions) * mean_corr;
            census.push(CellTrack {
                positions: td.positions.clone(),
                mean_corr,
                range: robust_range(&td.positions),
            });
            if best.as_ref().is_none_or(|(s, _)| score > *s) {
                td.subwindow = Some((ci, ri));
                td.mean_corr = Some(mean_corr);
                best = Some((score, td));
            }
        }
    }
    let mut winner = best.expect("the grid always has at least one sub-window").1;
    // The channel census: does any other sub-window carry a
    // coherent channel of its own — locked, sustained motion
    // that is not the winner's channel? The census is what a
    // later carrier-ambiguity judgement is made from; it is
    // recorded either way, so the selection can be audited.
    let w_std = std_dev(&winner.positions);
    let alt_floor = ALT_RANGE_FLOOR_PX.max(ALT_RANGE_FRAC * robust_range(&winner.positions));
    let mut alt: Option<(f64, f64)> = None;
    for (idx, cell) in census.iter().enumerate() {
        if Some((idx % cols, idx / cols)) == winner.subwindow {
            continue;
        }
        if cell.mean_corr < GRAD_REANCHOR_CORR || cell.range < alt_floor {
            continue;
        }
        let apart = rms_diff(&cell.positions, &winner.positions)
            > (CHANNEL_MATCH_RMS_FRAC * w_std).max(CHANNEL_MATCH_RMS_FLOOR_PX);
        if apart && alt.is_none_or(|(_, r)| cell.range > r) {
            alt = Some((cell.mean_corr, cell.range));
        }
    }
    winner.distinct_alt = alt;
    winner
}

// ----------------------------------------------------------------
// Statistics over one track.
// ----------------------------------------------------------------

fn spacing(positions: &[f64]) -> Value {
    let mut bins = [0_u64; SPACING_EDGES.len() + 1];
    let (mut micro, mut large) = (0_u64, 0_u64);
    for pair in positions.windows(2) {
        let step = (pair[1] - pair[0]).abs();
        let bin = SPACING_EDGES
            .iter()
            .position(|edge| step < *edge)
            .unwrap_or(SPACING_EDGES.len());
        bins[bin] += 1;
        micro += u64::from(step < 0.5);
        large += u64::from(step >= 2.0);
    }
    json!({
        "unit": "analysis px per sample step",
        "bin_upper_edges": SPACING_EDGES,
        "counts": bins,
        "micro_large_ratio": if large == 0 { Value::Null } else { json!(round3(micro as f64 / large as f64)) },
    })
}

/// The lost test on a gradient track's per-step correlations:
/// the track was locked before the stretch (at least
/// LOST_LOCK_MIN_STEPS steps averaging at or above the
/// re-anchor floor), then spent at least LOST_MIN_MS below the
/// floor. Returns (lost_from_ms, stretch_ms) of the first such
/// stretch. Whether an anchor verified again afterwards is
/// reported by the caller in the reason, not used to acquit:
/// the window's quantities integrate the lost stretch either
/// way, so they are refused either way.
/// The lost test on a gradient track's per-step correlations:
/// the track was locked before the stretch (at least
/// LOST_LOCK_MIN_STEPS steps averaging at or above the
/// re-anchor floor), then spent a stretch of at least
/// LOST_MIN_MS with at least LOST_BELOW_SHARE of its steps
/// below the floor. Returns (lost_from_ms, stretch_ms) of the
/// first such stretch, the stretch extended while its density
/// holds. Whether an anchor verified again afterwards is
/// reported by the caller in the reason, not used to acquit:
/// the window's quantities integrate the lost stretch either
/// way, so they are refused either way.
fn target_lost(step_corrs: &[f64], samples: &Samples) -> Option<(f64, f64)> {
    let n = step_corrs.len();
    if n == 0 {
        return None;
    }
    // Prefix count of below-floor steps, for span shares.
    let mut below = vec![0_usize; n + 1];
    for (i, c) in step_corrs.iter().enumerate() {
        below[i + 1] = below[i] + usize::from(*c < GRAD_REANCHOR_CORR);
    }
    let share = |a: usize, b: usize| -> f64 {
        if b <= a {
            0.0
        } else {
            (below[b] - below[a]) as f64 / (b - a) as f64
        }
    };
    for a in LOST_LOCK_MIN_STEPS..n {
        if step_corrs[a] >= GRAD_REANCHOR_CORR {
            continue;
        }
        let locked_before = step_corrs[..a].iter().sum::<f64>() / a as f64
            >= GRAD_REANCHOR_CORR;
        if !locked_before {
            continue;
        }
        // The first span end reaching LOST_MIN_MS from a; if
        // even the span to the last step is shorter, there is
        // no lost stretch starting here.
        let mut b = a + 1;
        while b < n && samples.t_ms(b) - samples.t_ms(a) < LOST_MIN_MS {
            b += 1;
        }
        if samples.t_ms(b) - samples.t_ms(a) < LOST_MIN_MS {
            continue;
        }
        if share(a, b) < LOST_BELOW_SHARE {
            continue;
        }
        // Extend the stretch while its density holds.
        let mut end = b;
        while end < n && share(a, end + 1) >= LOST_BELOW_SHARE {
            end += 1;
        }
        return Some((samples.t_ms(a), samples.t_ms(end) - samples.t_ms(a)));
    }
    None
}

fn holds(positions: &[f64], frozen: &[bool], samples: &Samples) -> Value {
    // Holds are counted on every frame of the measured window,
    // never on the kept samples alone. The sampler drops a
    // repeated frame because the frame is identical to its
    // predecessor — which makes the dropped frame's step a held
    // step by construction, and dropping it before counting
    // charged the whole span between two kept samples to the
    // arriving step's verdict: a step spanning two repeated
    // frames and one moving frame read as three frames of
    // motion. (The C-05 bell: sample-step counting read 0.331,
    // the trace's every-frame truth is 0.360, and which sample
    // the window started on moved the reading by more than the
    // gap.) Each sample step therefore expands to its frame
    // steps: the interior steps are the repeated frames (held,
    // and frozen — the content is the previous frame), and the
    // arriving step carries the sample step's own displacement
    // and frozen flag.
    let steps = positions.len().saturating_sub(1);
    let frame_t = |frame: usize| -> f64 {
        match &samples.frame_ms {
            Some(times) => times[frame],
            None => frame as f64 * 1000.0 / samples.container_fps,
        }
    };
    let (mut held_ms, mut total_ms) = (0.0, 0.0);
    let (mut frozen_steps, mut living_steps) = (0_u64, 0_u64);
    let mut runs_ms: Vec<f64> = Vec::new();
    let mut run_start: Option<usize> = None;
    for step in 0..steps {
        let (f0, f1) = (samples.index[step], samples.index[step + 1]);
        let moved = (positions[step + 1] - positions[step]).abs() >= HOLD_PX;
        for frame in f0..f1 {
            let dt = frame_t(frame + 1) - frame_t(frame);
            total_ms += dt;
            let arriving = frame + 1 == f1;
            if !arriving || !moved {
                held_ms += dt;
                if !arriving || frozen[step] {
                    frozen_steps += 1;
                } else {
                    living_steps += 1;
                }
                run_start.get_or_insert(frame);
            } else if let Some(start) = run_start.take() {
                // The hold lasts until the first frame that moves.
                runs_ms.push(round3(frame_t(frame + 1) - frame_t(start)));
            }
        }
    }
    if let Some(start) = run_start {
        runs_ms.push(round3(frame_t(samples.index[steps]) - frame_t(start)));
    }
    let listed = runs_ms.len().min(HOLD_RUNS_LISTED_MAX);
    json!({
        "held_fraction_of_time": if total_ms > 0.0 { round3(held_ms / total_ms) } else { 0.0 },
        "runs": runs_ms.len(),
        "runs_ms": runs_ms[..listed],
        "runs_truncated": runs_ms.len() > listed,
        "frozen_held_steps": frozen_steps,
        "living_held_steps": living_steps,
    })
}

/// Resample the track onto a uniform grid of `dt_ms`.
fn uniform(positions: &[f64], samples: &Samples, dt_ms: f64) -> Vec<f64> {
    let end = samples.t_ms(positions.len() - 1);
    let count = (end / dt_ms).floor() as usize + 1;
    let mut out = Vec::with_capacity(count);
    let mut seg = 0_usize;
    for k in 0..count {
        let t = k as f64 * dt_ms;
        while seg + 2 < positions.len() && samples.t_ms(seg + 1) < t {
            seg += 1;
        }
        let (t0, t1) = (samples.t_ms(seg), samples.t_ms(seg + 1));
        let f = if t1 > t0 {
            ((t - t0) / (t1 - t0)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        out.push(positions[seg] + f * (positions[seg + 1] - positions[seg]));
    }
    out
}

/// Time (ms) at which the uniform series first reaches `level` along
/// `sign` from index `from`, linearly interpolated between samples.
fn crossing(grid: &[f64], from: usize, level: f64, sign: f64, dt_ms: f64) -> Option<f64> {
    (from.max(1)..grid.len())
        .find(|k| sign * (grid[*k] - level) >= 0.0)
        .map(|k| {
            let (a, b) = (grid[k - 1], grid[k]);
            let f = if b != a {
                ((level - a) / (b - a)).clamp(0.0, 1.0)
            } else {
                1.0
            };
            (k as f64 - 1.0 + f) * dt_ms
        })
}

/// Onset → settle timing and overshoot of one region's net move.
/// Travel is the settled end value minus the first sample; the end
/// value is the mean of the tail, and the tail must sit inside the
/// settle band or the region is reported `not_settled` (never given
/// an invented settle time).
fn transition(grid: &[f64], dt_ms: f64) -> Value {
    if grid.len() < OSC_SAMPLES_MIN {
        return json!({"verdict": "insufficient_samples"});
    }
    let tail_len = (grid.len() as f64 * TAIL_FRAC).ceil().max(3.0) as usize;
    let tail = &grid[grid.len() - tail_len..];
    let end = tail.iter().sum::<f64>() / tail_len as f64;
    let travel = end - grid[0];
    if travel.abs() < TRAVEL_MIN_PX {
        return json!({"verdict": "no_travel", "travel_px": round3(travel)});
    }
    let sign = travel.signum();
    let band = (SETTLE_FRAC * travel.abs()).max(HOLD_PX);
    if tail.iter().any(|v| (v - end).abs() > band) {
        return json!({"verdict": "not_settled", "travel_px": round3(travel)});
    }
    let at = |frac: f64| grid[0] + frac * travel;
    let onset = crossing(grid, 1, at(ONSET_FRAC), sign, dt_ms);
    let rise_end = crossing(grid, 1, at(1.0 - ONSET_FRAC), sign, dt_ms);
    // Settle: the sample after the last one outside the band, timed
    // at the band edge it crossed inward.
    let last_out = (0..grid.len())
        .rev()
        .find(|k| (grid[*k] - end).abs() > band);
    let settle = last_out.map_or(0.0, |k| {
        let (a, b) = (grid[k] - end, grid[k + 1] - end);
        let edge = band * a.signum();
        let f = if b != a {
            ((edge - a) / (b - a)).clamp(0.0, 1.0)
        } else {
            1.0
        };
        (k as f64 + f) * dt_ms
    });
    let (peak_k, peak) = grid
        .iter()
        .enumerate()
        .map(|(k, v)| (k, sign * (v - end)))
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .unwrap_or((0, 0.0));
    let overshoot = peak.max(0.0);
    json!({
        "verdict": "measured",
        "travel_px": round3(travel),
        "onset_ms": onset.map(round3),
        "rise_10_90_ms": onset.zip(rise_end).map(|(a, b)| round3(b - a)),
        "settle_ms": round3(settle),
        "onset_to_settle_ms": onset.map(|a| round3(settle - a)),
        "overshoot_ratio": round3(overshoot / travel.abs()),
        "overshoot_peak_ms": if overshoot > 0.0 { json!(round3(peak_k as f64 * dt_ms)) } else { Value::Null },
    })
}

/// Remove the least-squares linear trend (and with it the mean).
/// Drift is measured and reported as its own quantity; a period
/// read from a trending series fights the trend's autocorrelation.
fn detrend(series: &[f64]) -> Vec<f64> {
    let n = series.len().max(1) as f64;
    let (sx, sy) = ((n - 1.0) * n / 2.0, series.iter().sum::<f64>());
    let sxx = (n - 1.0) * n * (2.0 * n - 1.0) / 6.0;
    let sxy: f64 = series.iter().enumerate().map(|(i, v)| i as f64 * v).sum();
    let denom = n * sxx - sx * sx;
    let slope = if denom.abs() > f64::EPSILON {
        (n * sxy - sx * sy) / denom
    } else {
        0.0
    };
    let intercept = (sy - slope * sx) / n;
    series
        .iter()
        .enumerate()
        .map(|(i, v)| v - (intercept + slope * i as f64))
        .collect()
}

fn demean(series: &[f64]) -> Vec<f64> {
    let mean = series.iter().sum::<f64>() / series.len().max(1) as f64;
    series.iter().map(|v| v - mean).collect()
}

fn autocorr(series: &[f64], lag: usize) -> f64 {
    let n = series.len();
    let energy: f64 = series.iter().map(|v| v * v).sum();
    if lag >= n || energy <= f64::EPSILON {
        return 0.0;
    }
    let sum: f64 = (0..n - lag).map(|i| series[i] * series[i + lag]).sum();
    sum / energy * n as f64 / (n - lag) as f64
}

fn oscillation(grid: &[f64], dt_ms: f64) -> Value {
    if grid.len() < OSC_SAMPLES_MIN {
        return json!({"verdict": "insufficient_samples"});
    }
    let series = detrend(grid);
    let max_lag = series.len() / 2;
    let ac: Vec<f64> = (0..=max_lag).map(|lag| autocorr(&series, lag)).collect();
    let Some(zero) = ac.iter().position(|v| *v < 0.0) else {
        return json!({"verdict": "none"});
    };
    let peak = (zero..max_lag).max_by(|a, b| ac[*a].total_cmp(&ac[*b]));
    let Some(peak) = peak.filter(|p| *p > 0 && ac[*p] >= OSC_PEAK_MIN) else {
        return json!({"verdict": "none"});
    };
    let refined = peak as f64 + parabola(ac[peak - 1], ac[peak], ac[peak + 1]);
    // Autocorrelation decides periodicity; the period itself comes
    // from extremum spacing when the motion is a measurable damped
    // swing (a decaying signal pulls the autocorrelation peak early).
    let fit = damped_fit(&series);
    let period_ms = fit.map_or(refined, |(period, _)| period) * dt_ms;
    let omega = 2.0 * std::f64::consts::PI / (period_ms / 1000.0);
    json!({
        "verdict": "periodic",
        "period_ms": round3(period_ms),
        "period_method": if fit.is_some() { "extremum_spacing" } else { "autocorrelation" },
        "autocorr_at_period": round3(ac[peak]),
        "damping_ratio": fit.map(|(_, z)| round3(z)),
        "natural_omega_rad_s": fit.map(|(_, z)| round3(omega / (1.0 - z * z).max(1e-9).sqrt())),
    })
}

/// Value at the parabolic vertex through three samples.
fn vertex_value(left: f64, mid: f64, right: f64) -> f64 {
    let denom = left - 2.0 * mid + right;
    if denom.abs() < f64::EPSILON {
        return mid;
    }
    mid - (left - right).powi(2) / (8.0 * denom)
}

/// Alternating extrema of a series: (refined time in samples,
/// refined value, is_max).
fn extrema(series: &[f64]) -> Vec<(f64, f64, bool)> {
    let mut out: Vec<(f64, f64, bool)> = Vec::new();
    for i in 1..series.len().saturating_sub(1) {
        let (l, m, r) = (series[i - 1], series[i], series[i + 1]);
        let is_max = m > l && m >= r;
        let is_min = m < l && m <= r;
        if (is_max || is_min) && out.last().is_none_or(|e| e.2 != is_max) {
            out.push((i as f64 + parabola(l, m, r), vertex_value(l, m, r), is_max));
        }
    }
    out
}

/// Half-cycle spans down to `DAMPING_SPAN_MIN_PX`, with the time of
/// each span's first extremum.
fn half_spans(points: &[(f64, f64, bool)]) -> Vec<(f64, f64)> {
    points
        .windows(2)
        .map(|pair| (pair[0].0, (pair[0].1 - pair[1].1).abs()))
        .take_while(|(_, span)| *span >= DAMPING_SPAN_MIN_PX)
        .collect()
}

/// Weighted least-squares slope of y on x.
fn wls_slope(points: &[(f64, f64, f64)]) -> f64 {
    let total: f64 = points.iter().map(|p| p.2).sum();
    let mx = points.iter().map(|p| p.2 * p.0).sum::<f64>() / total;
    let my = points.iter().map(|p| p.2 * p.1).sum::<f64>() / total;
    let num: f64 = points.iter().map(|p| p.2 * (p.0 - mx) * (p.1 - my)).sum();
    let den: f64 = points.iter().map(|p| p.2 * (p.0 - mx).powi(2)).sum();
    if den <= f64::EPSILON { 0.0 } else { num / den }
}

/// Damped period (samples) from extremum spacing, and the damping
/// ratio from the log decrement of successive half-cycle spans
/// (offset-invariant; weighted by span², the inverse variance of
/// ln(span) under constant absolute tracking error). `None` with
/// fewer than three spans.
fn damped_fit(series: &[f64]) -> Option<(f64, f64)> {
    let points = extrema(series);
    let spans = half_spans(&points);
    if spans.len() < 3 {
        return None;
    }
    let used = &points[..=spans.len()];
    let times: Vec<(f64, f64, f64)> = used
        .iter()
        .enumerate()
        .map(|(k, e)| (k as f64, e.0, 1.0))
        .collect();
    let half_period = wls_slope(&times);
    let logs: Vec<(f64, f64, f64)> = spans
        .iter()
        .enumerate()
        .map(|(k, (_, span))| (k as f64, span.ln(), span * span))
        .collect();
    // The slope is per half cycle; the log decrement is per cycle.
    let delta = -2.0 * wls_slope(&logs);
    let two_pi = 2.0 * std::f64::consts::PI;
    Some((
        2.0 * half_period,
        (delta / (two_pi * two_pi + delta * delta).sqrt()).max(0.0),
    ))
}

fn lag(driver: &[f64], secondary: &[f64], dt_ms: f64) -> Value {
    let (d, s) = (demean(driver), demean(secondary));
    let n = d.len().min(s.len());
    let window = ((LAG_WINDOW_S * 1000.0 / dt_ms) as usize).min(n / 2);
    if window < 2 {
        return json!({"verdict": "insufficient_samples"});
    }
    let corr =
        |k: usize| -> f64 { (0..n - k).map(|i| d[i] * s[i + k]).sum::<f64>() / (n - k) as f64 };
    let scores: Vec<f64> = (0..=window).map(corr).collect();
    let best = (0..=window)
        .max_by(|a, b| scores[*a].total_cmp(&scores[*b]))
        .unwrap_or(0);
    let refined = if best > 0 && best < window {
        best as f64 + parabola(scores[best - 1], scores[best], scores[best + 1])
    } else {
        best as f64
    };
    let std = |v: &[f64]| (v.iter().map(|x| x * x).sum::<f64>() / v.len().max(1) as f64).sqrt();
    json!({
        "verdict": "measured",
        "lag_ms": round3(refined * dt_ms),
        "lag_grid_steps": round3(refined),
        "amplitude_ratio": if std(&d) > 0.0 { json!(round3(std(&s) / std(&d))) } else { Value::Null },
    })
}

// ----------------------------------------------------------------
// The measurement.
// ----------------------------------------------------------------

fn sad_ops(samples: &Samples, doc: &RoiDoc) -> u64 {
    let side = (2 * SEARCH_PX + 1) as u64;
    // The budget funds the nominal per-step match. A re-anchoring
    // step costs more (the re-match, and now the first-frame
    // verification), as the pre-cure re-match always did; that
    // extra is absorbed, not funded — funding the worst step would
    // refuse jobs the nominal budget has always admitted.
    // A small-target region funds at the same rate: per step it
    // builds one gradient field per sub-window and evaluates the
    // same (2·SEARCH_PX+1)² displacements per sub-window on a
    // quarter-density lattice, and the sub-windows tile the
    // region, so a step of the gradient basis costs about a step
    // of SSD on the same window, not a multiple of it.
    let per_step: u64 = doc
        .rois
        .iter()
        .map(|r| (r.w * r.h) as u64 * (side * side + 1))
        .sum();
    per_step * samples.index.len().saturating_sub(1) as u64
}

/// Measure every region of `doc` over `frames`. Pure and
/// deterministic: the same frames and document give the same bytes.
#[cfg(test)]
pub fn measure(frames: &GrayFrames, doc: &RoiDoc) -> Result<Value, FathomError> {
    measure_timed_with_track(frames, None, doc, false)
}

/// As `measure`, with per-frame presentation times (ms) when the
/// source is variable-rate: every time in the output then comes
/// from the source clock, not from the nominal rate. Battery
/// shorthand for `measure_timed_with_track(..., false)` — the
/// tool path calls the track-aware entry directly.
#[cfg(test)]
pub fn measure_timed(
    frames: &GrayFrames,
    frame_ms: Option<&[f64]>,
    doc: &RoiDoc,
) -> Result<Value, FathomError> {
    measure_timed_with_track(frames, frame_ms, doc, false)
}

/// Measure with per-frame presentation times (ms) when the source
/// is variable-rate: every time in the output then comes from the
/// source clock, not from the nominal rate. With `include_track`,
/// each region also carries its per-sample track and search
/// diagnostic; without it the output carries no track block.
pub fn measure_timed_with_track(
    frames: &GrayFrames,
    frame_ms: Option<&[f64]>,
    doc: &RoiDoc,
    include_track: bool,
) -> Result<Value, FathomError> {
    measure_impl(frames, frame_ms, doc, include_track)
}

fn measure_impl(
    frames: &GrayFrames,
    frame_ms: Option<&[f64]>,
    doc: &RoiDoc,
    include_track: bool,
) -> Result<Value, FathomError> {
    assert!(frames.fps > 0.0, "the caller stamps a positive frame rate");
    let samples = sample_frames_timed(frames, frame_ms)?;
    let ops = sad_ops(&samples, doc);
    if ops > SAD_OPS_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!(
                "the measurement needs {ops} SAD operations (max {SAD_OPS_MAX}); shorten the range or shrink the regions"
            ),
        ));
    }
    let effective_fps = samples.effective_fps(frames.len());
    let dt_ms = 1000.0 / effective_fps;
    let mut tracks: Vec<(String, Vec<f64>)> = Vec::new();
    let mut regions = serde_json::Map::new();
    // Certification side data: every region's sample positions
    // and small-target census finding, for the carrier-ambiguity
    // pass after the loop (the driver may be authored after its
    // secondaries), and the refusals of record, which the
    // coupling block then honours.
    let mut sides: Vec<(String, Vec<f64>, Option<(f64, f64)>)> = Vec::new();
    let mut refusals: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    for roi in &doc.rois {
        let TrackData {
            positions,
            offsets,
            frozen,
            boundary_steps,
            max_step_px,
            reanchors,
            anchor_corrections,
            subwindow,
            step_corrs,
            reanchor_events,
            mean_corr,
            distinct_alt,
        } = match roi.basis {
            Basis::Ssd => track(frames, &samples, roi),
            Basis::SmallTarget => track_small_target(frames, &samples, roi),
        };
        let grid = if positions.len() >= 2 {
            uniform(&positions, &samples, dt_ms)
        } else {
            positions.clone()
        };
        let end_s = samples.t_ms(positions.len() - 1) / 1000.0;
        let mut region = json!({
            "role": format!("{:?}", roi.role).to_lowercase(),
            "axis": format!("{:?}", roi.axis).to_lowercase(),
            "basis": match roi.basis {
                Basis::Ssd => "ssd",
                Basis::SmallTarget => "small_target",
            },
            "net_travel_px": round3(positions.last().copied().unwrap_or(0.0)),
            "drift_px_per_s": if end_s > 0.0 { round3(positions.last().copied().unwrap_or(0.0) / end_s) } else { 0.0 },
            "reanchors": reanchors,
            "anchor_corrections": anchor_corrections,
            "spacing": spacing(&positions),
            "holds": holds(&positions, &frozen, &samples),
            "oscillation": oscillation(&grid, dt_ms),
            "transition": transition(&grid, dt_ms),
        });
        // Target certification, first tier (this region's own
        // track): a small-target winner that never locked, or
        // that locked and then lost its target, does not carry
        // the region's quantities. The refusal nulls the held
        // fraction and the period here and is recorded for the
        // coupling block; the track itself stays in the output
        // as the diagnostic it is.
        if roi.basis == Basis::SmallTarget {
            let refusal = match mean_corr {
                Some(mc) if mc < GRAD_REANCHOR_CORR => Some((
                    "target_not_found",
                    format!(
                        "the winning sub-window's mean match correlation is {mc:.3}, \
                         below the {GRAD_REANCHOR_CORR} lock floor the tracker itself \
                         re-anchors at; no sub-window locked onto a target, so this \
                         region's quantities are not measurements of one"
                    ),
                )),
                Some(_) => target_lost(&step_corrs, &samples).map(|(from_ms, stretch_ms)| {
                    let reacquired = reanchor_events
                        .iter()
                        .any(|(step, verified)| *verified && samples.t_ms(step + 1) > from_ms + stretch_ms);
                    (
                        "target_lost",
                        format!(
                            "the track was locked, then spent {stretch_ms:.0} ms below \
                             the {GRAD_REANCHOR_CORR} lock floor from {from_ms:.0} ms; \
                             {}an anchor verified against the first frame again after \
                             the stretch, and the window's quantities integrate the \
                             lost stretch either way, so they are refused, not \
                             reported from a track that was elsewhere",
                            if reacquired { "" } else { "no " }
                        ),
                    )
                }),
                None => None,
            };
            if let Some((verdict, reason)) = refusal {
                region["reliability"] =
                    json!({"verdict": verdict, "reason": reason});
                region["holds"]["held_fraction_of_time"] = Value::Null;
                region["oscillation"]["period_ms"] = Value::Null;
                refusals.insert(roi.name.clone(), (verdict.to_string(), reason));
            }
        }
        // The reliability label: a track that re-anchored on most
        // steps while travelling only a few pixels, with most of
        // its anchors unverified against the first frame, cannot
        // support a negative finding — its silences are labelled,
        // not hidden.
        let steps = positions.len().saturating_sub(1);
        let axis_range = positions.iter().copied().fold(f64::NEG_INFINITY, f64::max)
            - positions.iter().copied().fold(f64::INFINITY, f64::min);
        if region["reliability"].is_null() && steps >= OSC_SAMPLES_MIN
            && (reanchors as f64) > UNRELIABLE_REANCHOR_SHARE * steps as f64
            && axis_range < UNRELIABLE_TRAVEL_MAX_PX
            && anchor_corrections * 2 < reanchors
        {
            region["reliability"] = json!({
                "verdict": "unreliable",
                "reason": format!(
                    "re-anchored on {reanchors} of {steps} steps while travelling                      {axis_range:.1} axis px, and only {anchor_corrections} of those                      anchors verified against the first frame; a 'none' oscillation                      verdict on this track is not a finding"
                ),
            });
        }
        if let Some((col, row)) = subwindow {
            // Which grid cell spoke for a small-target region,
            // so the selection is inspectable after the fact.
            region["subwindow"] = json!([col, row]);
        }
        if include_track {
            // The verification artefact: where the tracked window
            // sat at every sample, so a person (or an overlay render)
            // can check the window followed the region. `frozen` on
            // sample i is the frozen flag of the step arriving at i;
            // the first sample has no arriving step.
            let track_samples: Vec<Value> = (0..positions.len())
                .map(|i| {
                    json!({
                        "t_ms": round3(samples.t_ms(i)),
                        "dx_px": round3(offsets[i].0),
                        "dy_px": round3(offsets[i].1),
                        "axis_px": round3(positions[i]),
                        "frozen": i > 0 && frozen[i - 1],
                    })
                })
                .collect();
            region["track"] = json!({
                "roi_px": [roi.x, roi.y, roi.w, roi.h],
                "search_radius_px": SEARCH_PX,
                "samples": track_samples,
                "search": {
                    "steps": positions.len().saturating_sub(1),
                    "boundary_steps": boundary_steps,
                    "max_step_px": round3(max_step_px),
                    "saturated": boundary_steps > 0,
                },
            });
        }
        sides.push((roi.name.clone(), positions.clone(), distinct_alt));
        regions.insert(roi.name.clone(), region);
        tracks.push((roi.name.clone(), grid));
    }
    // Target certification, second tier: carrier ambiguity. A
    // small-target secondary whose winning channel is the
    // driver's own channel, point for point and in spread,
    // while the region's census found another coherent channel
    // in the same window, cannot be certified as the part's
    // channel — the selection may have measured the carrier
    // with the part's channel present and unmeasured. When the
    // census found no second channel, the window holds one
    // channel only and the winner's reading stands, a coupling
    // of 1.0 included: certification judges the track, never
    // the value.
    if let Some(driver_name) = &doc.driver {
        let driver_side = sides.iter().find(|(n, _, _)| n == driver_name);
        if let Some((_, dpos, _)) = driver_side {
            let d_std = std_dev(dpos);
            if d_std > 0.0 {
                for roi in doc.rois.iter().filter(|r| {
                    r.role == Role::Secondary && r.basis == Basis::SmallTarget
                }) {
                    if refusals.contains_key(&roi.name) {
                        continue;
                    }
                    let Some((_, pos, alt)) =
                        sides.iter().find(|(n, _, _)| n == &roi.name)
                    else {
                        continue;
                    };
                    let Some((alt_corr, alt_range)) = alt else {
                        continue;
                    };
                    let ratio = std_dev(pos) / d_std;
                    let rms = rms_diff(pos, dpos);
                    if rms <= CHANNEL_MATCH_RMS_FRAC * d_std
                        && (CARRIER_STD_RATIO_MIN..=CARRIER_STD_RATIO_MAX).contains(&ratio)
                    {
                        let reason = format!(
                            "the winning sub-window's channel is the driver \
                             '{driver_name}' channel point for point (rms {rms:.2} px \
                             against a driver spread of {d_std:.2} px, spread ratio \
                             {ratio:.2}), while another sub-window carries a \
                             coherent channel of its own (mean correlation \
                             {alt_corr:.2}, sustained travel {alt_range:.1} px) that \
                             was not measured; the reported channel cannot be \
                             certified as the part's own, so the coupling is \
                             refused rather than reported as the carrier's motion"
                        );
                        let region = regions
                            .get_mut(&roi.name)
                            .expect("every authored region was measured");
                        region["reliability"] = json!({
                            "verdict": "carrier_ambiguous",
                            "reason": reason,
                        });
                        region["holds"]["held_fraction_of_time"] = Value::Null;
                        region["oscillation"]["period_ms"] = Value::Null;
                        refusals.insert(
                            roi.name.clone(),
                            ("carrier_ambiguous".to_string(), reason),
                        );
                    }
                }
            }
        }
    }
    let driver_refusal = doc
        .driver
        .as_ref()
        .and_then(|d| refusals.get(d))
        .cloned();
    let coupling = coupling_block(doc, &tracks, dt_ms, &refusals, driver_refusal.as_ref());
    let face_order = face_order(doc, &regions);
    let mut body = json!({
        "schema": MEASURE_SCHEMA,
        "method": "every source frame decoded once, timed by its presentation time when reported (cadence.timebase), else the nominal rate; gray8 analysis scale; dup runs <= 3 container frames = capture cadence (the repeated frames still count in hold accounting: held fractions are counted on every frame of the window, never on the kept samples alone); anchored SSD block match ±8 px with parabolic refinement; autocorrelation periodicity, extremum-spacing period; span²-weighted log-decrement damping over half-cycle spans; cross-correlation lag; transition onset/rise at 10/90 % of travel, settle within ±5 % of travel, overshoot past the settled tail mean; regions authored with basis small_target are tracked by anchored gradient-lattice correlation over a sub-window grid, the cell with the largest coherence-weighted sustained travel speaking for the region; a small-target region whose winning cell never locked is labelled target_not_found, one that locked and then spent 500 ms or more below the lock floor is labelled target_lost, and one whose winning channel is the driver's own channel while another sub-window carries a coherent channel of its own is labelled carrier_ambiguous — in each case the region's reliability carries the verdict and its held fraction, period and coupling are refused (null), never reported from an uncertified track; certification judges the track, never the reported value, so a certified channel whose coupling is 1.0 stands as measured",
        "cadence": {
            "container_fps": round3(frames.fps),
            "frames": frames.len(),
            "samples": samples.index.len(),
            "duplicate_frames": samples.duplicate_frames,
            "capture_dup_runs": samples.capture_dup_runs.len(),
            "authored_hold_runs": samples.hold_runs_frames.len(),
            "effective_fps": round3(effective_fps),
            "timebase": timebase(frame_ms),
        },
        "regions": regions,
        "coupling": coupling,
        "face_order": face_order,
    });
    let digest = sha256_hex(&serde_json::to_vec(&body).unwrap_or_default());
    body["digest"] = json!(format!("sha256:{digest}"));
    Ok(body)
}

/// Face regions with a measured transition, in onset order (ties by
/// name), so expression feature ordering is read, not guessed.
fn face_order(doc: &RoiDoc, regions: &serde_json::Map<String, Value>) -> Value {
    let mut order: Vec<(f64, &str)> = doc
        .rois
        .iter()
        .filter(|roi| roi.role == Role::Face)
        .filter_map(|roi| {
            let onset = regions.get(&roi.name)?["transition"]["onset_ms"].as_f64()?;
            Some((onset, roi.name.as_str()))
        })
        .collect();
    order.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(b.1)));
    json!(
        order
            .iter()
            .map(|(onset, name)| json!({"name": name, "onset_ms": onset}))
            .collect::<Vec<_>>()
    )
}

/// Which clock timed the samples, with the source interval spread
/// when it is presentation time.
fn timebase(frame_ms: Option<&[f64]>) -> Value {
    let Some(times) = frame_ms else {
        return json!({"clock": "nominal_fps"});
    };
    let mut deltas: Vec<f64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    if deltas.is_empty() {
        return json!({"clock": "presentation_time", "frames": times.len()});
    }
    deltas.sort_by(f64::total_cmp);
    let mut distinct: Vec<i64> = deltas.iter().map(|d| (d * 100.0).round() as i64).collect();
    distinct.dedup();
    json!({
        "clock": "presentation_time",
        "frames": times.len(),
        "interval_ms": {
            "min": round3(deltas[0]),
            "median": round3(deltas[deltas.len() / 2]),
            "max": round3(deltas[deltas.len() - 1]),
            "distinct_at_10us": distinct.len(),
        },
    })
}

fn coupling_block(
    doc: &RoiDoc,
    tracks: &[(String, Vec<f64>)],
    dt_ms: f64,
    refusals: &std::collections::HashMap<String, (String, String)>,
    driver_refusal: Option<&(String, String)>,
) -> Value {
    let Some(driver_name) = &doc.driver else {
        return json!({});
    };
    let Some((_, driver)) = tracks.iter().find(|(name, _)| name == driver_name) else {
        return json!({});
    };
    let mut out = serde_json::Map::new();
    for roi in doc.rois.iter().filter(|r| r.role == Role::Secondary) {
        if let Some((_, track)) = tracks.iter().find(|(name, _)| *name == roi.name) {
            // A refused region — or a refused driver, whose
            // channel no coupling can be computed against —
            // reports the refusal, never a number computed from
            // the uncertified track.
            if let Some((verdict, reason)) = refusals.get(&roi.name).or(driver_refusal) {
                out.insert(
                    roi.name.clone(),
                    json!({
                        "verdict": verdict,
                        "reason": reason,
                        "lag_ms": Value::Null,
                        "lag_grid_steps": Value::Null,
                        "amplitude_ratio": Value::Null,
                    }),
                );
            } else {
                out.insert(roi.name.clone(), lag(driver, track, dt_ms));
            }
        }
    }
    json!({"driver": driver_name, "secondaries": out})
}

// ----------------------------------------------------------------
// The tool.
// ----------------------------------------------------------------

fn bounded_f64(args: &Value, key: &str, default: f64, max: f64) -> Result<f64, FathomError> {
    match args.get(key) {
        None => Ok(default),
        Some(value) => value
            .as_f64()
            .filter(|v| *v >= 0.0 && *v <= max)
            .ok_or_else(|| {
                invalid(format!(
                    "argument '{key}' must be a number within 0..={max}"
                ))
            }),
    }
}

/// `measure_reference_motion`: decode the range, parse the ROI
/// document at the analysis scale, measure.
pub fn measure_reference_motion(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let _subject = subject_for_file_with_bound(&target, VIDEO_BYTES_MAX)?;
    let roi_doc = args
        .get("roi")
        .ok_or_else(|| invalid("argument 'roi' (a fathom-motion-roi/1 document) is required"))?;
    let start_s = bounded_f64(args, "start_s", 0.0, 86_400.0)?;
    let seconds = bounded_f64(args, "seconds", SECONDS_DEFAULT, SECONDS_MAX)?;
    let edge = match args.get("analysis_edge") {
        None => EDGE_DEFAULT,
        Some(value) => value
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .filter(|v| (64..=EDGE_MAX).contains(v))
            .ok_or_else(|| {
                invalid(format!(
                    "argument 'analysis_edge' must be within 64..={EDGE_MAX}"
                ))
            })?,
    };
    let include_track = match args.get("include_track") {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| invalid("argument 'include_track' must be a boolean"))?,
    };
    let scratch = paths::state_subdir(config, "motion-measure-scratch")?
        .join(format!("run-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot create the scratch dir: {error}"),
        )
    })?;
    let result = run(
        config,
        &target,
        roi_doc,
        &RunOptions {
            start_s,
            seconds,
            edge,
            include_track,
        },
        &scratch,
    );
    std::fs::remove_dir_all(&scratch).ok();
    result
}

/// The tool's range and output options, parsed once from the call.
#[derive(Clone, Copy)]
struct RunOptions {
    start_s: f64,
    seconds: f64,
    edge: usize,
    include_track: bool,
}

fn run(
    config: &Config,
    target: &Path,
    roi_doc: &Value,
    opts: &RunOptions,
    scratch: &Path,
) -> Result<Value, FathomError> {
    let RunOptions {
        start_s,
        seconds,
        edge,
        include_track,
    } = *opts;
    let probe = crate::anim::probe_media(config, target, scratch)?;
    let scale = (edge as f64 / probe.width.max(probe.height) as f64).min(1.0);
    let w = (((probe.width as f64 * scale) as usize) / 2 * 2).max(16);
    let h = (((probe.height as f64 * scale) as usize) / 2 * 2).max(16);
    let doc = parse_roi_doc(roi_doc, scale, w, h)?;
    // Every source frame once, with its presentation time: a
    // variable-rate source is never timed by its nominal rate.
    let (mut frames, frame_ms) = crate::anim::decode_gray_timed(
        config,
        target,
        scratch,
        (w, h),
        Some(start_s),
        Some(seconds),
    )?;
    frames.fps = probe.fps;
    if frames.len() < OSC_SAMPLES_MIN {
        return Err(invalid("the range decodes to too few frames to measure"));
    }
    let mut out = measure_timed_with_track(&frames, Some(&frame_ms), &doc, include_track)?;
    out["range"] = json!({"start_s": round3(start_s), "seconds": round3(seconds), "analysis": [w, h], "scale": round3(scale)});
    Ok(out)
}

// ----------------------------------------------------------------
// Battery: synthetic fixtures with known constants. Half
// validation, half adversarial.
// ----------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// G1's spring-A fixture measured, for consumers' tests (G3).
    pub(crate) fn fixture_spring_measure() -> Value {
        let (zeta, f_n) = (0.08_f64, 1.5_f64);
        let w_n = 2.0 * std::f64::consts::PI * f_n;
        let w_d = w_n * (1.0 - zeta * zeta).sqrt();
        let frames = clip(60.0, 240, |i| {
            let t = i as f64 / 60.0;
            vec![(
                48.0 + 14.0 * (-zeta * w_n * t).exp() * (w_d * t).cos(),
                48.0,
            )]
        });
        measure(
            &frames,
            &doc(vec![roi("hair", "primary", 50, 36, "x")], None),
        )
        .unwrap()
    }

    const SIZE: usize = 96;
    const BG: f64 = 64.0;

    /// One frame: flat background plus gaussian blobs at (x, y).
    fn frame(blobs: &[(f64, f64)]) -> Vec<u8> {
        let mut out = vec![0_u8; SIZE * SIZE];
        for y in 0..SIZE {
            for x in 0..SIZE {
                let mut v = BG;
                for (bx, by) in blobs {
                    let d2 = (x as f64 - bx).powi(2) + (y as f64 - by).powi(2);
                    v += 150.0 * (-d2 / (2.0 * 3.0 * 3.0)).exp();
                }
                out[y * SIZE + x] = v.round().clamp(0.0, 255.0) as u8;
            }
        }
        out
    }

    fn clip(fps: f64, count: usize, at: impl Fn(usize) -> Vec<(f64, f64)>) -> GrayFrames {
        let mut data = Vec::with_capacity(SIZE * SIZE * count);
        for i in 0..count {
            data.extend(frame(&at(i)));
        }
        GrayFrames {
            width: SIZE,
            height: SIZE,
            fps,
            data,
        }
    }

    fn roi(name: &str, role: &str, x: usize, y: usize, axis: &str) -> Value {
        json!({"name": name, "role": role, "x": x, "y": y, "w": 24, "h": 24, "axis": axis})
    }

    /// A blob moving along x while the light fades up and down by 6
    /// gray levels a frame: the look of the patch keeps changing, so
    /// the tracker has to re-anchor about every other frame.
    fn fading_clip(count: usize, x: impl Fn(usize) -> f64) -> GrayFrames {
        let mut out = clip(60.0, count, |i| vec![(x(i), 48.0)]);
        let (frames, _) = out.data.as_chunks_mut::<{ SIZE * SIZE }>();
        for (i, px) in frames.iter_mut().enumerate() {
            let phase = i % 12;
            let light = 6 * phase.min(12 - phase) as u8;
            px.iter_mut().for_each(|v| *v = v.saturating_add(light));
        }
        out
    }

    fn doc(rois: Vec<Value>, driver: Option<&str>) -> RoiDoc {
        let mut v = json!({"schema": ROI_SCHEMA, "rois": rois});
        if let Some(d) = driver {
            v["driver"] = json!(d);
        }
        parse_roi_doc(&v, 1.0, SIZE, SIZE).expect("fixture document parses")
    }

    /// Relative-tolerance check; prints the measured value as the run
    /// artefact (collect with --nocapture).
    fn within(actual: f64, expected: f64, rel: f64) -> bool {
        let error = (actual - expected).abs() / expected.abs();
        println!("G1 measured={actual} expected={expected} rel_error={error:.4} tol={rel}");
        error <= rel
    }

    // --- validation ---

    #[test]
    fn sine_period_is_recovered_within_two_percent() {
        let t = |i: usize| i as f64 / 60.0;
        let frames = clip(60.0, 240, |i| {
            vec![(
                48.0 + 10.0 * (2.0 * std::f64::consts::PI * t(i) / 0.8).sin(),
                48.0,
            )]
        });
        let out = measure(
            &frames,
            &doc(vec![roi("bob", "primary", 30, 36, "x")], None),
        )
        .unwrap();
        let period = out["regions"]["bob"]["oscillation"]["period_ms"]
            .as_f64()
            .unwrap();
        assert!(within(period, 800.0, 0.02), "period {period} ms");
    }

    #[test]
    fn damped_spring_constants_are_recovered_within_five_percent() {
        let (zeta, f_n) = (0.08_f64, 1.5_f64);
        let w_n = 2.0 * std::f64::consts::PI * f_n;
        let w_d = w_n * (1.0 - zeta * zeta).sqrt();
        let frames = clip(60.0, 240, |i| {
            let t = i as f64 / 60.0;
            vec![(
                48.0 + 14.0 * (-zeta * w_n * t).exp() * (w_d * t).cos(),
                48.0,
            )]
        });
        let out = measure(
            &frames,
            &doc(vec![roi("hair", "primary", 50, 36, "x")], None),
        )
        .unwrap();
        let osc = &out["regions"]["hair"]["oscillation"];
        let z = osc["damping_ratio"].as_f64().unwrap();
        let w = osc["natural_omega_rad_s"].as_f64().unwrap();
        assert!(within(z, zeta, 0.05), "zeta {z}");
        assert!(within(w, w_n, 0.05), "omega {w}");
    }

    #[test]
    fn a_second_unseen_spring_on_the_other_axis_is_recovered() {
        // Not the fixture the method was developed against: heavier
        // damping, lower frequency, vertical axis.
        let (zeta, f_n) = (0.15_f64, 1.0_f64);
        let w_n = 2.0 * std::f64::consts::PI * f_n;
        let w_d = w_n * (1.0 - zeta * zeta).sqrt();
        let frames = clip(60.0, 300, |i| {
            let t = i as f64 / 60.0;
            vec![(
                48.0,
                46.0 + 18.0 * (-zeta * w_n * t).exp() * (w_d * t).cos(),
            )]
        });
        let out = measure(
            &frames,
            &doc(vec![roi("tail", "primary", 36, 52, "y")], None),
        )
        .unwrap();
        let osc = &out["regions"]["tail"]["oscillation"];
        let z = osc["damping_ratio"].as_f64().unwrap();
        let w = osc["natural_omega_rad_s"].as_f64().unwrap();
        assert!(within(z, zeta, 0.05), "zeta {z} ({osc})");
        assert!(within(w, w_n, 0.05), "omega {w} ({osc})");
    }

    #[test]
    fn authored_hold_runs_are_recovered_exactly() {
        // Move 20 frames, hold 30, move 20, hold 45, move 20 (60 fps).
        let x = |i: usize| -> f64 {
            match i {
                0..20 => 30.0 + i as f64,
                20..50 => 50.0,
                50..70 => 49.0 - (i - 50) as f64 * 0.9,
                70..115 => 30.0,
                _ => 30.0 + (i - 114) as f64,
            }
        };
        let frames = clip(60.0, 135, |i| vec![(x(i), 48.0)]);
        let out = measure(
            &frames,
            &doc(vec![roi("hand", "primary", 18, 36, "x")], None),
        )
        .unwrap();
        let holds = &out["regions"]["hand"]["holds"];
        assert_eq!(holds["runs_ms"], json!([500.0, 750.0]), "{holds}");
        assert_eq!(out["cadence"]["authored_hold_runs"], 2);
    }

    #[test]
    fn secondary_lag_is_recovered_within_one_frame() {
        let pos = |i: f64| 10.0 * (2.0 * std::f64::consts::PI * i / 60.0 / 0.9).sin();
        let frames = clip(60.0, 240, |i| {
            vec![
                (30.0 + pos(i as f64), 24.0),
                (66.0 + pos(i as f64 - 6.0), 72.0),
            ]
        });
        let rois = vec![
            roi("hips", "primary", 6, 12, "x"),
            roi("skirt", "secondary", 42, 60, "x"),
        ];
        let out = measure(&frames, &doc(rois, Some("hips"))).unwrap();
        let lag = out["coupling"]["secondaries"]["skirt"]["lag_ms"]
            .as_f64()
            .unwrap();
        println!("G1 lag_ms={lag} expected=100 tol_ms=16.667");
        assert!((lag - 100.0).abs() <= 1000.0 / 60.0, "lag {lag} ms");
    }

    #[test]
    fn measurement_is_byte_identical_across_runs() {
        let frames = clip(60.0, 120, |i| {
            vec![(48.0 + 8.0 * (i as f64 / 9.0).sin(), 48.0)]
        });
        let d = doc(vec![roi("bob", "primary", 30, 36, "x")], None);
        let a = serde_json::to_vec(&measure(&frames, &d).unwrap()).unwrap();
        let b = serde_json::to_vec(&measure(&frames, &d).unwrap()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn track_output_is_absent_by_default_and_additive_on_request() {
        let frames = clip(60.0, 20, |i| vec![(48.0 + 1.5 * i as f64, 48.0)]);
        let d = doc(vec![roi("dot", "primary", 36, 36, "x")], None);
        let plain = measure(&frames, &d).unwrap();
        assert!(
            plain["regions"]["dot"].get("track").is_none(),
            "the default output carries no track block"
        );
        let tracked = measure_timed_with_track(&frames, None, &d, true).unwrap();
        // Additive only: removing the track block (and the digest,
        // which is computed over the body) leaves the plain bytes.
        let mut stripped = tracked.clone();
        stripped["regions"]["dot"]
            .as_object_mut()
            .unwrap()
            .remove("track");
        stripped["digest"] = plain["digest"].clone();
        assert_eq!(
            serde_json::to_vec(&stripped).unwrap(),
            serde_json::to_vec(&plain).unwrap(),
            "include_track only adds the track block"
        );
        let track = &tracked["regions"]["dot"]["track"];
        assert_eq!(track["roi_px"], json!([36, 36, 24, 24]));
        assert_eq!(track["search_radius_px"], SEARCH_PX);
        let samples = track["samples"].as_array().unwrap();
        assert_eq!(samples.len(), 20);
        assert_eq!(samples[0]["t_ms"], 0.0);
        assert_eq!(samples[0]["dx_px"], 0.0);
        assert_eq!(samples[0]["frozen"], false);
        // The blob moves +1.5 px per frame along x and not at all
        // along y: the tracked window must follow it sample by
        // sample (that is what an overlay render checks visually).
        for (i, s) in samples.iter().enumerate() {
            let dx = s["dx_px"].as_f64().unwrap();
            let expected = 1.5 * i as f64;
            assert!(
                (dx - expected).abs() <= 0.6,
                "sample {i}: dx {dx} vs expected {expected}"
            );
            assert!(s["dy_px"].as_f64().unwrap().abs() <= 0.6);
            assert_eq!(s["axis_px"], s["dx_px"], "axis is x: axis_px == dx_px");
        }
        let search = &track["search"];
        assert_eq!(search["steps"], 19);
        assert_eq!(search["boundary_steps"], 0);
        assert_eq!(search["saturated"], false);
        assert!(within(search["max_step_px"].as_f64().unwrap(), 1.5, 0.4));
    }

    #[test]
    fn a_long_loop_returns_to_its_start_through_hundreds_of_reanchors() {
        // Four slow loops of +-10 px, 4 s each, ending where they
        // began. The speed stays under 0.27 px per frame.
        let at = |i: usize| 48.0 + 10.0 * (std::f64::consts::TAU * i as f64 / 240.0).sin();
        let frames = fading_clip(961, at);
        let d = doc(vec![roi("bob", "primary", 36, 36, "x")], None);
        let out = measure_timed_with_track(&frames, None, &d, true).unwrap();
        let bob = &out["regions"]["bob"];
        let net = bob["net_travel_px"].as_f64().unwrap();
        println!("loop net={net} reanchors={}", bob["reanchors"]);
        assert!(
            bob["reanchors"].as_u64().unwrap() >= 300,
            "{}",
            bob["reanchors"]
        );
        assert!(net.abs() <= 0.5, "net {net} px after whole loops");
        for (i, s) in bob["track"]["samples"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            let (got, want) = (s["dx_px"].as_f64().unwrap(), at(i) - 48.0);
            assert!((got - want).abs() <= 0.5, "sample {i}: {got} vs {want}");
        }
    }

    /// A patch with a known small cycle under changing light and
    /// deformation: a gaussian blob whose centre rides `amp` px
    /// either way on the y axis with the given period in frames,
    /// whose width breathes twice per cycle, under the same light
    /// ramp as `fading_clip`. The near-still defect of record, as a
    /// fixture.
    fn deforming_clip(count: usize, period_frames: f64, amp: f64) -> GrayFrames {
        let mut data = Vec::with_capacity(SIZE * SIZE * count);
        for i in 0..count {
            let t = i as f64;
            let y = 48.0 + amp * (std::f64::consts::TAU * t / period_frames).sin();
            let sigma = 3.0 + 0.6 * (std::f64::consts::TAU * t / (period_frames * 0.5)).sin();
            let mut frame = vec![0_u8; SIZE * SIZE];
            for yy in 0..SIZE {
                for xx in 0..SIZE {
                    let d2 = (xx as f64 - 48.0).powi(2) / (2.0 * sigma * sigma)
                        + (yy as f64 - y).powi(2) / (2.0 * 3.0 * 3.0);
                    frame[yy * SIZE + xx] =
                        (BG + 150.0 * (-d2).exp()).round().clamp(0.0, 255.0) as u8;
                }
            }
            data.extend(frame);
        }
        let mut out = GrayFrames {
            width: SIZE,
            height: SIZE,
            fps: 60.0,
            data,
        };
        let (frames, _) = out.data.as_chunks_mut::<{ SIZE * SIZE }>();
        for (i, px) in frames.iter_mut().enumerate() {
            let phase = i % 12;
            let light = 6 * phase.min(12 - phase) as u8;
            px.iter_mut().for_each(|v| *v = v.saturating_add(light));
        }
        out
    }

    #[test]
    fn a_small_cycle_under_changing_light_is_recovered_within_two_percent() {
        // The defect of record, as a fixture: a 3 px peak-to-peak
        // cycle of 550 ms (33 frames at 60 fps) under changing light
        // and a deforming patch. The tracker must live in the
        // re-anchor regime here, verify most anchors against the
        // first frame, and still read the period.
        let frames = deforming_clip(660, 33.0, 1.5);
        let out = measure(
            &frames,
            &doc(vec![roi("bob", "primary", 36, 36, "y")], None),
        )
        .unwrap();
        let bob = &out["regions"]["bob"];
        let reanchors = bob["reanchors"].as_u64().unwrap();
        let corrections = bob["anchor_corrections"].as_u64().unwrap();
        println!("fixture reanchors={reanchors} corrections={corrections}");
        assert!(
            reanchors * 2 > 659,
            "the fixture must force re-anchoring on most steps, got {reanchors}"
        );
        assert!(
            corrections * 2 >= reanchors,
            "most anchors must verify against the first frame, got {corrections} of {reanchors}"
        );
        let period = bob["oscillation"]["period_ms"]
            .as_f64()
            .expect("the cycle is seen");
        assert!(within(period, 550.0, 0.02), "period {period} ms");
        assert!(
            bob.get("reliability").is_none(),
            "a verified track is not labelled unreliable"
        );
    }

    /// A patch that churns in place: a static fine checkerboard
    /// locks the SSD position to the true origin while a smooth
    /// random field, redrawn every frame, keeps the match error
    /// past the re-anchor threshold and the origin window's
    /// correlation with later frames low — motion no position
    /// series can be trusted from, because there is none.
    fn churning_clip(count: usize) -> GrayFrames {
        // Static part: a fine checkerboard, +-6 around 128. Its
        // shift penalty locks the SSD position to the true origin,
        // but its variance is small. Moving part: a smooth random
        // field (4x4 control grid, bilinear), redrawn independently
        // every frame at +-32. The field keeps the match error far
        // past the re-anchor threshold and the origin window's
        // correlation with later frames low, while its smoothness
        // and size keep the frame-to-frame change under the
        // hard-cut detector.
        let mut data = Vec::with_capacity(SIZE * SIZE * count);
        for i in 0..count {
            let mut state = 0x2545_F491_u64 ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut next = move || {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 59) as i32 // 0..32
            };
            let mut grid = [[0.0_f64; 4]; 4];
            for row in grid.iter_mut() {
                for v in row.iter_mut() {
                    *v = (next() - 16) as f64 * 2.0; // -32..+30
                }
            }
            let mut frame = vec![BG as u8; SIZE * SIZE];
            for yy in 0..24_usize {
                for xx in 0..24_usize {
                    let gx = xx as f64 * 3.0 / 23.0;
                    let gy = yy as f64 * 3.0 / 23.0;
                    let (x0, y0) = (gx as usize, gy as usize);
                    let (x1, y1) = ((x0 + 1).min(3), (y0 + 1).min(3));
                    let (fx, fy) = (gx - x0 as f64, gy - y0 as f64);
                    let blob = grid[y0][x0] * (1.0 - fx) * (1.0 - fy)
                        + grid[y0][x1] * fx * (1.0 - fy)
                        + grid[y1][x0] * (1.0 - fx) * fy
                        + grid[y1][x1] * fx * fy;
                    let checker = if (xx + yy) % 2 == 0 { 6.0 } else { -6.0 };
                    frame[(36 + yy) * SIZE + (36 + xx)] =
                        (128.0 + checker + blob).round().clamp(0.0, 255.0) as u8;
                }
            }
            data.extend(frame);
        }
        GrayFrames {
            width: SIZE,
            height: SIZE,
            fps: 60.0,
            data,
        }
    }

    #[test]
    fn an_unverifiable_near_still_track_is_labelled_unreliable() {
        let frames = churning_clip(330);
        let out = measure(
            &frames,
            &doc(vec![roi("bob", "primary", 36, 36, "y")], None),
        )
        .unwrap();
        let bob = &out["regions"]["bob"];
        let reanchors = bob["reanchors"].as_u64().unwrap();
        let corrections = bob["anchor_corrections"].as_u64().unwrap();
        println!("guard reanchors={reanchors} corrections={corrections}");
        assert!(
            reanchors * 2 > 329,
            "the guard fixture must churn anchors, got {reanchors}"
        );
        assert!(
            corrections * 2 < reanchors,
            "the guard fixture must mostly fail verification, got {corrections} of {reanchors}"
        );
        assert_eq!(
            bob["reliability"]["verdict"],
            json!("unreliable"),
            "the track is labelled unreliable"
        );
    }

    #[test]
    fn a_slow_pan_keeps_its_travel_through_reanchors() {
        // 0.3 px per frame rounds to a standstill at every re-anchor.
        let frames = fading_clip(81, |i| 36.0 + 0.3 * i as f64);
        let d = doc(vec![roi("dot", "primary", 24, 36, "x")], None);
        let out = measure(&frames, &d).unwrap();
        let dot = &out["regions"]["dot"];
        assert!(
            dot["reanchors"].as_u64().unwrap() >= 25,
            "{}",
            dot["reanchors"]
        );
        assert!(within(dot["net_travel_px"].as_f64().unwrap(), 24.0, 0.03));
    }

    // --- adversarial ---

    #[test]
    fn a_still_region_under_fading_light_does_not_drift() {
        // Off the pixel grid, so every match carries a fraction that a
        // faulty running total would add up.
        let frames = fading_clip(481, |_| 48.4);
        let d = doc(vec![roi("dot", "primary", 36, 36, "x")], None);
        let dot = &measure(&frames, &d).unwrap()["regions"]["dot"];
        assert!(
            dot["reanchors"].as_u64().unwrap() >= 150,
            "{}",
            dot["reanchors"]
        );
        assert!(dot["net_travel_px"].as_f64().unwrap().abs() <= 0.1, "{dot}");
    }

    #[test]
    fn reanchors_are_counted_per_region_and_only_when_they_happen() {
        // Steady light: one anchor serves the whole clip. Then the
        // light fades over the lower half only, where "busy" sits.
        let at = |i: usize| vec![(30.0 + 0.2 * i as f64, 30.0), (72.0, 70.0)];
        let steady = clip(60.0, 60, at);
        let mut changing = clip(60.0, 60, at);
        let faded = fading_clip(60, |_| 48.0).data;
        let flat = clip(60.0, 60, |_| vec![(48.0, 48.0)]).data;
        for (i, px) in changing.data.iter_mut().enumerate() {
            if i / SIZE % SIZE >= 50 {
                *px = px.saturating_add(faded[i] - flat[i]);
            }
        }
        let d = doc(
            vec![
                roi("plain", "primary", 18, 18, "x"),
                roi("busy", "plane", 60, 58, "x"),
            ],
            None,
        );
        let count = |frames: &GrayFrames, name: &str| {
            measure(frames, &d).unwrap()["regions"][name]["reanchors"].as_u64()
        };
        assert_eq!(count(&steady, "plain"), Some(0));
        assert_eq!(count(&steady, "busy"), Some(0));
        assert_eq!(count(&changing, "plain"), Some(0));
        assert!(count(&changing, "busy") > Some(10));
    }

    #[test]
    fn track_search_diagnostic_fires_when_motion_outruns_the_radius() {
        // The blob moves 12 px per frame; the search radius is 8.
        // The window cannot keep up, so matches pile onto the search
        // boundary: the diagnostic must say so, and the under-read
        // travel must be visible — a clipped track is reported,
        // never silently trusted.
        let frames = clip(60.0, 6, |i| vec![(16.0 + 12.0 * i as f64, 48.0)]);
        let d = doc(vec![roi("dot", "primary", 4, 36, "x")], None);
        let out = measure_timed_with_track(&frames, None, &d, true).unwrap();
        let search = &out["regions"]["dot"]["track"]["search"];
        assert_eq!(search["saturated"], true);
        assert!(
            search["boundary_steps"].as_u64().unwrap() > 0,
            "boundary steps counted: {search}"
        );
        let travel = out["regions"]["dot"]["net_travel_px"].as_f64().unwrap();
        assert!(travel < 60.0, "clipped travel {travel} < the true 60 px");
    }

    #[test]
    fn capture_duplication_reports_the_true_cadence_and_period() {
        // 40 fps content captured at 120 fps: every frame shown 3 times.
        let frames = clip(120.0, 480, |i| {
            let t = (i / 3) as f64 / 40.0;
            vec![(
                48.0 + 10.0 * (2.0 * std::f64::consts::PI * t / 0.8).sin(),
                48.0,
            )]
        });
        let out = measure(
            &frames,
            &doc(vec![roi("bob", "primary", 30, 36, "x")], None),
        )
        .unwrap();
        let fps = out["cadence"]["effective_fps"].as_f64().unwrap();
        assert!(within(fps, 40.0, 0.02), "effective fps {fps}");
        assert_eq!(
            out["cadence"]["authored_hold_runs"], 0,
            "capture dups are not holds"
        );
        let period = out["regions"]["bob"]["oscillation"]["period_ms"]
            .as_f64()
            .unwrap();
        assert!(within(period, 800.0, 0.02), "period {period} ms");
    }

    #[test]
    fn a_hard_cut_inside_the_range_is_refused_by_frame() {
        let frames = clip(
            60.0,
            60,
            |i| if i < 30 { vec![(30.0, 30.0)] } else { vec![] },
        );
        let mut data = frames.data;
        for px in data[30 * SIZE * SIZE..].iter_mut() {
            *px = 220;
        }
        let cut = GrayFrames {
            width: SIZE,
            height: SIZE,
            fps: 60.0,
            data,
        };
        let error =
            measure(&cut, &doc(vec![roi("bob", "primary", 30, 36, "x")], None)).unwrap_err();
        assert!(
            error.to_string().contains("between frames 29 and 30"),
            "{error}"
        );
    }

    #[test]
    fn a_static_clip_is_all_hold_and_no_oscillation() {
        let frames = clip(60.0, 90, |_| vec![(48.0, 48.0)]);
        let out = measure(
            &frames,
            &doc(vec![roi("bob", "primary", 30, 36, "x")], None),
        )
        .unwrap();
        let region = &out["regions"]["bob"];
        assert_ne!(region["oscillation"]["verdict"], "periodic");
        assert_eq!(region["holds"]["held_fraction_of_time"], 1.0);
        assert_eq!(region["holds"]["living_held_steps"], 0);
    }

    #[test]
    fn regions_outside_the_frame_or_misnamed_are_refused_by_name() {
        let outside = json!({"schema": ROI_SCHEMA, "rois": [roi("arm", "primary", 80, 80, "x")]});
        let error = parse_roi_doc(&outside, 1.0, SIZE, SIZE).unwrap_err();
        assert!(
            error.to_string().contains("roi 'arm' lies outside"),
            "{error}"
        );
        let dangling = json!({"schema": ROI_SCHEMA, "rois": [roi("arm", "primary", 0, 0, "x")], "driver": "hips"});
        let error = parse_roi_doc(&dangling, 1.0, SIZE, SIZE).unwrap_err();
        assert!(error.to_string().contains("driver 'hips'"), "{error}");
        let wrong = json!({"schema": "other/1", "rois": []});
        assert!(parse_roi_doc(&wrong, 1.0, SIZE, SIZE).is_err());
    }

    #[test]
    fn living_holds_are_told_from_frozen_holds() {
        // A hold whose content shimmers (brightness wobble) while the
        // feature stays put: held steps, but not frozen.
        let mut frames = clip(60.0, 60, |_| vec![(48.0, 48.0)]);
        for i in 0..60 {
            let delta = if i % 2 == 0 { 0 } else { 3 };
            let stride = SIZE * SIZE;
            for px in frames.data[i * stride..(i + 1) * stride].iter_mut() {
                *px = px.saturating_add(delta);
            }
        }
        let out = measure(&frames, &doc(vec![roi("face", "face", 36, 36, "x")], None)).unwrap();
        let holds = &out["regions"]["face"]["holds"];
        assert!(holds["living_held_steps"].as_u64().unwrap() > 0, "{holds}");
        assert_eq!(holds["frozen_held_steps"], 0, "{holds}");
    }

    // --- G1 increment 2: transition timing, overshoot, face order ---

    /// Smoothstep ease from `x0` to `x0 + travel`, starting at `t0` s,
    /// lasting `dur` s.
    fn ease(t: f64, x0: f64, travel: f64, t0: f64, dur: f64) -> f64 {
        let u = ((t - t0) / dur).clamp(0.0, 1.0);
        x0 + travel * (3.0 * u * u - 2.0 * u * u * u)
    }

    /// Time (s) at which the smoothstep reaches `frac` of its travel.
    fn ease_time(frac: f64, t0: f64, dur: f64) -> f64 {
        let (mut lo, mut hi) = (0.0_f64, 1.0_f64);
        for _ in 0..60 {
            let mid = (lo + hi) / 2.0;
            if 3.0 * mid * mid - 2.0 * mid * mid * mid < frac {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        t0 + dur * lo
    }

    fn near_ms(actual: f64, expected: f64, tol_ms: f64) -> bool {
        println!(
            "G1i2 measured={actual} expected={expected:.3} abs_error={:.3} tol={tol_ms}",
            (actual - expected).abs()
        );
        (actual - expected).abs() <= tol_ms
    }

    #[test]
    fn eased_transition_onset_rise_and_settle_are_recovered_within_a_frame() {
        let frames = clip(60.0, 180, |i| {
            vec![(ease(i as f64 / 60.0, 36.0, 16.0, 1.0, 0.4), 48.0)]
        });
        let out = measure(&frames, &doc(vec![roi("lid", "face", 24, 36, "x")], None)).unwrap();
        let tr = &out["regions"]["lid"]["transition"];
        assert_eq!(tr["verdict"], "measured", "{tr}");
        let frame = 1000.0 / 60.0;
        let onset = ease_time(0.10, 1.0, 0.4) * 1000.0;
        let rise = (ease_time(0.90, 1.0, 0.4) - ease_time(0.10, 1.0, 0.4)) * 1000.0;
        let settle = ease_time(0.95, 1.0, 0.4) * 1000.0;
        assert!(
            near_ms(tr["onset_ms"].as_f64().unwrap(), onset, frame),
            "{tr}"
        );
        assert!(
            near_ms(tr["rise_10_90_ms"].as_f64().unwrap(), rise, frame),
            "{tr}"
        );
        assert!(
            near_ms(tr["settle_ms"].as_f64().unwrap(), settle, frame),
            "{tr}"
        );
        assert!(
            within(tr["travel_px"].as_f64().unwrap(), 16.0, 0.05),
            "{tr}"
        );
    }

    #[test]
    fn step_response_overshoot_matches_the_damping_closed_form() {
        // Underdamped step: overshoot = exp(-pi*zeta/sqrt(1-zeta^2)).
        let (zeta, f_n, travel, t0) = (0.3_f64, 2.0_f64, 16.0_f64, 0.5_f64);
        let w_n = 2.0 * std::f64::consts::PI * f_n;
        let w_d = w_n * (1.0 - zeta * zeta).sqrt();
        let x = |t: f64| {
            if t < t0 {
                return 36.0;
            }
            let s = t - t0;
            let env = (-zeta * w_n * s).exp();
            36.0 + travel
                * (1.0
                    - env * ((w_d * s).cos() + zeta / (1.0 - zeta * zeta).sqrt() * (w_d * s).sin()))
        };
        let frames = clip(60.0, 240, |i| vec![(x(i as f64 / 60.0), 48.0)]);
        let out = measure(
            &frames,
            &doc(vec![roi("skirt", "secondary", 24, 36, "x")], None),
        )
        .unwrap();
        let tr = &out["regions"]["skirt"]["transition"];
        let expected = (-std::f64::consts::PI * zeta / (1.0 - zeta * zeta).sqrt()).exp();
        assert!(
            within(tr["overshoot_ratio"].as_f64().unwrap(), expected, 0.05),
            "{tr}"
        );
        // First peak at t0 + pi / w_d.
        let peak = (t0 + std::f64::consts::PI / w_d) * 1000.0;
        assert!(
            near_ms(
                tr["overshoot_peak_ms"].as_f64().unwrap(),
                peak,
                2.0 * 1000.0 / 60.0
            ),
            "{tr}"
        );
    }

    #[test]
    fn face_features_are_ordered_by_onset() {
        let frames = clip(60.0, 180, |i| {
            let t = i as f64 / 60.0;
            vec![
                (ease(t, 36.0, 12.0, 1.2, 0.3), 30.0),
                (ease(t, 36.0, 12.0, 0.9, 0.3), 66.0),
            ]
        });
        let out = measure(
            &frames,
            &doc(
                vec![
                    roi("brow", "face", 24, 18, "x"),
                    roi("mouth", "face", 24, 54, "x"),
                ],
                None,
            ),
        )
        .unwrap();
        let order: Vec<&str> = out["face_order"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert_eq!(order, ["mouth", "brow"], "{}", out["face_order"]);
    }

    #[test]
    fn a_static_region_has_no_travel_and_no_invented_timing() {
        let frames = clip(60.0, 120, |_| vec![(48.0, 48.0)]);
        let out = measure(&frames, &doc(vec![roi("still", "face", 36, 36, "x")], None)).unwrap();
        let tr = &out["regions"]["still"]["transition"];
        assert_eq!(tr["verdict"], "no_travel", "{tr}");
        assert!(
            tr.get("settle_ms").is_none() && tr.get("onset_ms").is_none(),
            "{tr}"
        );
        assert_eq!(out["face_order"], json!([]));
    }

    #[test]
    fn a_motion_that_never_settles_is_not_given_a_settle_time() {
        // A steady drift ending mid-move: the tail is not inside the band.
        let frames = clip(60.0, 180, |i| vec![(36.0 + 16.0 * i as f64 / 180.0, 48.0)]);
        let out = measure(
            &frames,
            &doc(vec![roi("drift", "primary", 24, 36, "x")], None),
        )
        .unwrap();
        let tr = &out["regions"]["drift"]["transition"];
        assert_eq!(tr["verdict"], "not_settled", "{tr}");
        assert!(tr.get("settle_ms").is_none(), "{tr}");
    }

    #[test]
    fn a_monotonic_ease_has_zero_overshoot_not_a_negative_one() {
        let frames = clip(60.0, 180, |i| {
            vec![(ease(i as f64 / 60.0, 36.0, 16.0, 0.5, 1.0), 48.0)]
        });
        let out = measure(
            &frames,
            &doc(vec![roi("arm", "primary", 24, 36, "x")], None),
        )
        .unwrap();
        let tr = &out["regions"]["arm"]["transition"];
        let ratio = tr["overshoot_ratio"].as_f64().unwrap();
        assert!((0.0..=0.02).contains(&ratio), "{tr}");
        if ratio == 0.0 {
            assert!(tr["overshoot_peak_ms"].is_null(), "{tr}");
        }
    }

    #[test]
    fn face_order_lists_only_face_regions_that_moved() {
        let frames = clip(60.0, 180, |i| {
            let t = i as f64 / 60.0;
            vec![
                (ease(t, 36.0, 12.0, 1.0, 0.3), 18.0),
                (48.0, 48.0),
                (ease(t, 36.0, 12.0, 0.5, 0.3), 78.0),
            ]
        });
        let out = measure(
            &frames,
            &doc(
                vec![
                    roi("lid", "face", 24, 6, "x"),
                    roi("cheek", "face", 36, 36, "x"),
                    roi("hand", "primary", 24, 66, "x"),
                ],
                None,
            ),
        )
        .unwrap();
        let order: Vec<&str> = out["face_order"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert_eq!(order, ["lid"], "{}", out["face_order"]);
    }

    // --- ASTRA 07: presentation-time clock (variable-rate sources) ---

    /// Deterministic irregular frame times: intervals cycle through
    /// 8.3, 16.7, 12.5 and 4.3 ms (a variable-rate screen capture).
    fn irregular_times(count: usize) -> Vec<f64> {
        let pattern = [8.3, 16.7, 12.5, 4.3];
        let mut t = 0.0;
        (0..count)
            .map(|i| {
                let now = t;
                t += pattern[i % pattern.len()];
                now
            })
            .collect()
    }

    fn sine_at(times: &[f64], period_ms: f64) -> GrayFrames {
        let mut f = clip(120.0, times.len(), |i| {
            vec![(
                48.0 + 10.0 * (2.0 * std::f64::consts::PI * times[i] / period_ms).sin(),
                48.0,
            )]
        });
        f.fps = 120.0; // the nominal label; the true mean rate is ~96 fps
        f
    }

    #[test]
    fn a_variable_rate_sine_is_timed_by_its_presentation_clock() {
        let times = irregular_times(480);
        let frames = sine_at(&times, 800.0);
        let out = measure_timed(
            &frames,
            Some(&times),
            &doc(vec![roi("bob", "primary", 30, 36, "x")], None),
        )
        .unwrap();
        let period = out["regions"]["bob"]["oscillation"]["period_ms"]
            .as_f64()
            .unwrap();
        assert!(within(period, 800.0, 0.02), "period {period}");
        assert_eq!(out["cadence"]["timebase"]["clock"], "presentation_time");
        assert_eq!(
            out["cadence"]["timebase"]["interval_ms"]["distinct_at_10us"],
            4
        );
    }

    #[test]
    fn the_same_frames_on_the_nominal_clock_are_mistimed() {
        // Control: the defect the presentation clock exists to remove.
        let times = irregular_times(480);
        let frames = sine_at(&times, 800.0);
        let out = measure(
            &frames,
            &doc(vec![roi("bob", "primary", 30, 36, "x")], None),
        )
        .unwrap();
        let period = out["regions"]["bob"]["oscillation"]["period_ms"]
            .as_f64()
            .unwrap();
        let error = (period - 800.0).abs() / 800.0;
        println!("ASTRA07 nominal-clock period={period} rel_error={error:.3}");
        assert!(
            error > 0.10,
            "nominal timing should be visibly wrong, got {period}"
        );
        assert_eq!(out["cadence"]["timebase"]["clock"], "nominal_fps");
    }

    #[test]
    fn a_constant_rate_clock_matches_the_nominal_path() {
        let times: Vec<f64> = (0..240).map(|i| i as f64 * 1000.0 / 60.0).collect();
        let frames = clip(60.0, 240, |i| {
            vec![(
                48.0 + 10.0 * (2.0 * std::f64::consts::PI * (i as f64 / 60.0) / 0.8).sin(),
                48.0,
            )]
        });
        let d = doc(vec![roi("bob", "primary", 30, 36, "x")], None);
        let timed = measure_timed(&frames, Some(&times), &d).unwrap();
        let nominal = measure(&frames, &d).unwrap();
        assert_eq!(timed["regions"], nominal["regions"]);
        assert_eq!(
            timed["cadence"]["effective_fps"],
            nominal["cadence"]["effective_fps"]
        );
    }

    #[test]
    fn a_hold_on_a_variable_clock_carries_its_true_duration() {
        // Moves 0.4 px/frame, holds from frame 100 until frame 140
        // moves (40 intervals of exactly 10 ms = 400 ms), moves back.
        // Elsewhere the clock alternates 8 / 16 ms.
        let mut times = vec![0.0];
        for i in 1..300 {
            let dt = if (101..=140).contains(&i) {
                10.0
            } else {
                [8.0, 16.0][i % 2]
            };
            times.push(times[i - 1] + dt);
        }
        let x = |i: usize| match i {
            0..100 => 30.0 + 0.4 * i as f64,
            100..140 => 70.0,
            _ => 70.0 - 0.4 * (i - 139) as f64,
        };
        let mut frames = clip(120.0, 300, |i| vec![(x(i), 48.0)]);
        frames.fps = 120.0;
        let out = measure_timed(
            &frames,
            Some(&times),
            &doc(vec![roi("arm", "primary", 18, 36, "x")], None),
        )
        .unwrap();
        let runs = out["regions"]["arm"]["holds"]["runs_ms"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        println!("ASTRA07 hold runs {runs:?}");
        assert!(
            runs.iter()
                .any(|r| (r.as_f64().unwrap() - 400.0).abs() < 1e-6),
            "{runs:?}"
        );
    }

    #[test]
    fn a_truncated_or_padded_timeline_is_refused() {
        let frames = sine_at(&irregular_times(100), 800.0);
        let d = doc(vec![roi("bob", "primary", 30, 36, "x")], None);
        for times in [irregular_times(99), irregular_times(101)] {
            let err = measure_timed(&frames, Some(&times), &d)
                .unwrap_err()
                .to_string();
            assert!(err.contains("truncated or padded"), "{err}");
        }
    }

    #[test]
    fn non_increasing_or_non_finite_times_are_refused() {
        let frames = sine_at(&irregular_times(100), 800.0);
        let d = doc(vec![roi("bob", "primary", 30, 36, "x")], None);
        let mut equal = irregular_times(100);
        equal[50] = equal[49];
        let mut nan = irregular_times(100);
        nan[10] = f64::NAN;
        for times in [equal, nan] {
            let err = measure_timed(&frames, Some(&times), &d)
                .unwrap_err()
                .to_string();
            assert!(err.contains("strictly increasing"), "{err}");
        }
    }

    #[test]
    fn showinfo_times_are_parsed_and_rebased_to_zero() {
        let log = "[Parsed_showinfo_2 @ 0x1] n:   0 pts:   383 pts_time:0.004256 duration:699\n\
                   frame=    1 fps=0.0 q=-0.0 size=N/A\n\
                   [Parsed_showinfo_2 @ 0x1] n:   1 pts:  1082 pts_time:0.012022 duration:1500\n";
        let pts = crate::anim::parse_showinfo_pts_ms(log).unwrap();
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[0], 0.0);
        assert!((pts[1] - 7.766).abs() < 1e-9, "{pts:?}");
    }

    #[test]
    fn a_malformed_or_backwards_showinfo_log_is_refused() {
        let bad = "[Parsed_showinfo_2 @ 0x1] n: 0 pts: 1 pts_time:abc\n";
        assert!(crate::anim::parse_showinfo_pts_ms(bad).is_err());
        let back = "[Parsed_showinfo_2 @ 0x1] n: 0 pts: 9 pts_time:0.5\n[Parsed_showinfo_2 @ 0x1] n: 1 pts: 2 pts_time:0.1\n";
        let err = crate::anim::parse_showinfo_pts_ms(back)
            .unwrap_err()
            .to_string();
        assert!(err.contains("strictly increase"), "{err}");
    }

    /// A dot orbiting on grey: motion in every region, no cut.
    fn orbit_clip(dir: &Path) -> std::path::PathBuf {
        let media = dir.join("orbit.mp4");
        let status = std::process::Command::new("ffmpeg")
            .args(["-y", "-v", "error", "-f", "lavfi", "-i"])
            .arg(
                "color=gray:s=128x128:r=60:d=6[bg];testsrc2=s=48x48:r=60:d=6,loop=-1:1[dot];\
                 [bg][dot]overlay=x='40+12*sin(6.2832*t)':y=40:shortest=1",
            )
            .args(["-c:v", "libx264", "-pix_fmt", "yuv420p"])
            .arg(&media)
            .status()
            .expect("ffmpeg is the lane's sampler and must exist");
        assert!(status.success(), "clip generation failed");
        media
    }

    #[test]
    fn a_window_ending_inside_the_clip_is_measured() {
        let dir = std::env::temp_dir().join(format!("fathom-mid-window-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let media = orbit_clip(&dir);
        let doc = json!({"schema": ROI_SCHEMA, "rois": [
            {"name": "dot", "role": "primary", "x": 24, "y": 32, "w": 80, "h": 64, "axis": "x"}
        ]});
        for (start_s, seconds) in [(0.0, 3.0), (1.0, 3.0), (1.0, 60.0)] {
            let opts = RunOptions {
                start_s,
                seconds,
                edge: 128,
                include_track: false,
            };
            let scratch = dir.join(format!("{start_s}+{seconds}"));
            std::fs::create_dir_all(&scratch).unwrap();
            let config = Config::from_toml_str("").unwrap();
            let measured = run(&config, &media, &doc, &opts, &scratch);
            assert!(
                measured.is_ok(),
                "{start_s}+{seconds}: {:?}",
                measured.err().map(|e| e.message)
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    // --------------------------------------------------------
    // The small-target basis: planted fixtures.
    // --------------------------------------------------------

    fn roi_with_basis(name: &str, basis: &str, x: usize, y: usize, w: usize, h: usize) -> Value {
        json!({"name": name, "role": "secondary", "x": x, "y": y, "w": w, "h": h, "axis": "y", "basis": basis})
    }

    fn err_percentile(track: &[f64], truth: &[f64], q: f64) -> f64 {
        let mut errs: Vec<f64> = track
            .iter()
            .zip(truth)
            .map(|(a, b)| (a - b).abs())
            .collect();
        errs.sort_by(f64::total_cmp);
        errs[((q * (errs.len() - 1) as f64).round() as usize).min(errs.len() - 1)]
    }

    #[test]
    fn small_target_basis_parses_and_unknown_basis_is_refused() {
        let d = doc(
            vec![roi_with_basis("bell", "small_target", 30, 30, 36, 36)],
            None,
        );
        assert_eq!(d.rois[0].basis, Basis::SmallTarget);
        let d = doc(vec![roi("bell", "secondary", 30, 30, "y")], None);
        assert_eq!(d.rois[0].basis, Basis::Ssd);
        let bad = json!({"schema": ROI_SCHEMA, "rois": [
            {"name": "bell", "role": "secondary", "x": 30, "y": 30, "w": 36, "h": 36, "axis": "y", "basis": "phase"}
        ]});
        let err = parse_roi_doc(&bad, 1.0, SIZE, SIZE).unwrap_err();
        assert!(err.message.contains("basis"), "{}", err.message);
    }

    #[test]
    fn split_span_tiles_axes_evenly() {
        assert_eq!(split_span(46, 3), vec![(0, 16), (16, 15), (31, 15)]);
        assert_eq!(split_span(49, 3), vec![(0, 17), (17, 16), (33, 16)]);
        assert_eq!(split_span(24, 3), vec![(0, 8), (8, 8), (16, 8)]);
        assert_eq!(split_span(10, 1), vec![(0, 10)]);
    }

    /// The bell disease, planted: a carrier texture translating
    /// on C(t); a disc whose rim and mask ride the carrier while
    /// its interior rides C(t) + B(t) — the part's own spring
    /// channel added inside a carrier-pinned outline, as the
    /// Phase 12 warp paints the bell. The part is 40 px across
    /// with the real bell's structure at scale: soft shading, a
    /// softened diagonal facet step, a wide soft specular
    /// stripe, a soft clapper shadow. (A mathematically pure
    /// two-flat-facet interior defeats the basis at travel
    /// extremes — its correlation peak compresses — which the
    /// lane record states; rendered parts carry the shading
    /// structure used here.) Returns the frames and the two
    /// truth series (carrier, interior), each relative to its
    /// first frame.
    fn bell_fixture(count: usize) -> (GrayFrames, Vec<f64>, Vec<f64>) {
        use std::f64::consts::PI;
        let carrier: Vec<f64> = (0..count)
            .map(|i| 3.0 * (2.0 * PI * i as f64 / 240.0).sin())
            .collect();
        let own: Vec<f64> = (0..count)
            .map(|i| 5.0 * (2.0 * PI * i as f64 / 150.0).sin())
            .collect();
        let interior_abs: Vec<f64> = carrier.iter().zip(&own).map(|(c, o)| c + o).collect();
        let mut data = Vec::with_capacity(SIZE * SIZE * count);
        for i in 0..count {
            let (c, b) = (carrier[i], interior_abs[i]);
            for y in 0..SIZE {
                for x in 0..SIZE {
                    let (fx, fy) = (x as f64, y as f64);
                    // Carrier: wavy bands translating on C(t).
                    let mut v = 100.0 + 45.0 * ((fy - c) * 0.45 + fx * 0.11).sin();
                    let (u, vv) = (fx - 48.0, fy - 48.0 - c);
                    let r = (u * u + vv * vv).sqrt();
                    if r <= 20.0 {
                        if r > 18.0 {
                            v = 205.0; // the rim rides the carrier
                        } else {
                            // The interior pattern rides C(t) + B(t).
                            let pv = fy - 48.0 - b;
                            v = 118.0
                                + 6.0 * (u * 0.2 + 0.7).sin()
                                + 4.0 * (pv * 0.2).cos()
                                + 50.0 / (1.0 + (-(pv + 0.8 * u) / 1.6).exp())
                                + 50.0 * (-(((u - 0.25 * pv - 3.0) / 3.5).powi(2))).exp()
                                - 40.0 * (-(((u - 4.0).powi(2) + (pv - 8.0).powi(2)) / 12.0)).exp();
                        }
                    }
                    data.push(v.round().clamp(0.0, 255.0) as u8);
                }
            }
        }
        let frames = GrayFrames {
            width: SIZE,
            height: SIZE,
            fps: 60.0,
            data,
        };
        let base = interior_abs[0];
        let interior: Vec<f64> = interior_abs.iter().map(|v| v - base).collect();
        (frames, carrier, interior)
    }

    #[test]
    fn small_target_basis_reads_the_parts_own_channel() {
        let (frames, carrier, interior) = bell_fixture(240);
        let samples = sample_frames_timed(&frames, None).unwrap();
        let at_samples =
            |series: &[f64]| -> Vec<f64> { samples.index.iter().map(|&fi| series[fi]).collect() };
        let (carrier, interior) = (at_samples(&carrier), at_samples(&interior));
        // The SSD basis reads the carrier, not the part: the
        // planted failure, reproduced in the battery.
        let ssd_doc = doc(vec![roi_with_basis("bell", "ssd", 27, 27, 42, 42)], None);
        let ssd = track(&frames, &samples, &ssd_doc.rois[0]);
        assert!(
            err_percentile(&ssd.positions, &carrier, 0.5) <= 0.35,
            "ssd vs carrier p50 {}",
            err_percentile(&ssd.positions, &carrier, 0.5)
        );
        assert!(
            err_percentile(&ssd.positions, &interior, 0.5) > 1.5,
            "ssd vs interior p50 {}",
            err_percentile(&ssd.positions, &interior, 0.5)
        );
        // The small-target basis reads the part's own channel.
        let st_doc = doc(
            vec![roi_with_basis("bell", "small_target", 27, 27, 42, 42)],
            None,
        );
        let st = track_small_target(&frames, &samples, &st_doc.rois[0]);
        assert_eq!(
            st.subwindow,
            Some((1, 1)),
            "the centre cell carries the part"
        );
        assert!(
            err_percentile(&st.positions, &interior, 0.5) <= 0.35,
            "small-target vs interior p50 {}",
            err_percentile(&st.positions, &interior, 0.5)
        );
        assert!(
            err_percentile(&st.positions, &interior, 0.9) <= 0.75,
            "small-target vs interior p90 {}",
            err_percentile(&st.positions, &interior, 0.9)
        );
        // The measure document names the basis and the cell, and
        // the measurement is deterministic.
        let out = measure(&frames, &st_doc).unwrap();
        assert_eq!(out["regions"]["bell"]["basis"], "small_target");
        assert_eq!(out["regions"]["bell"]["subwindow"], json!([1, 1]));
        let again = measure(&frames, &st_doc).unwrap();
        assert_eq!(out["digest"], again["digest"]);
    }

    #[test]
    fn small_target_basis_agrees_with_ssd_on_a_clean_target() {
        // A lone rigid patch oscillating inside its window: both
        // bases must read the same motion — the new basis invents
        // nothing when the window is not mixed.
        use std::f64::consts::PI;
        // Soft edges: a hard-edged patch under sub-pixel motion
        // renders identical consecutive frames, which the
        // sampler reads as capture duplication.
        let mut data = Vec::with_capacity(SIZE * SIZE * 180);
        for i in 0..180 {
            let cy = 48.0 + 4.0 * (2.0 * PI * i as f64 / 90.0).sin();
            for y in 0..SIZE {
                for x in 0..SIZE {
                    let (u, pv) = (x as f64 - 48.0, y as f64 - cy);
                    let alpha = ((7.5 - u.abs().max(pv.abs())) / 2.0).clamp(0.0, 1.0);
                    let mut p = 105.0 + 45.0 / (1.0 + (-(pv + 0.7 * u) / 1.2).exp());
                    p -= 35.0 * (-(((u - 2.0).powi(2) + (pv - 2.0).powi(2)) / 6.0)).exp();
                    let v = 64.0 + alpha * (p - 64.0);
                    data.push(v.round().clamp(0.0, 255.0) as u8);
                }
            }
        }
        let frames = GrayFrames {
            width: SIZE,
            height: SIZE,
            fps: 60.0,
            data,
        };
        let samples = sample_frames_timed(&frames, None).unwrap();
        let truth: Vec<f64> = samples
            .index
            .iter()
            .map(|&fi| 4.0 * (2.0 * PI * fi as f64 / 90.0).sin())
            .collect();
        let ssd_doc = doc(vec![roi_with_basis("dot", "ssd", 33, 33, 30, 30)], None);
        let ssd = track(&frames, &samples, &ssd_doc.rois[0]);
        assert!(
            err_percentile(&ssd.positions, &truth, 0.9) <= 0.75,
            "ssd vs truth p90 {}",
            err_percentile(&ssd.positions, &truth, 0.9)
        );
        let st_doc = doc(
            vec![roi_with_basis("dot", "small_target", 33, 33, 30, 30)],
            None,
        );
        let st = track_small_target(&frames, &samples, &st_doc.rois[0]);
        assert!(st.subwindow.is_some());
        // The bound is a full pixel, not the planted bell
        // fixture's 0.35: on noiseless synthetic content a rim
        // cell can out-score the part's own cell (its apparent
        // motion is the same channel, distorted by up to ~0.9 px
        // median as the rim's profile morphs across the cell) --
        // on rendered material the coherence term separates the
        // two (0.92 vs 0.81 on the Phase 12 bell). The claim here
        // is the basis reads the same motion SSD reads, not a
        // different one.
        assert!(
            err_percentile(&st.positions, &truth, 0.5) <= 1.0,
            "small-target vs truth p50 {}",
            err_percentile(&st.positions, &truth, 0.5)
        );
        assert!(
            err_percentile(&st.positions, &truth, 0.9) <= 1.5,
            "small-target vs truth p90 {}",
            err_percentile(&st.positions, &truth, 0.9)
        );
    }
    // --- Target certification: the C-05 regimes, planted. ---

    /// The bell window of `bell_fixture` — carrier bands, a disc
    /// whose rim rides the carrier — with the interior's channel
    /// set by `part`: "own" (its own spring), "glued" (the
    /// carrier's channel exactly), "slower" (half the carrier's),
    /// "absent" (no disc; the window holds the carrier and one
    /// unrelated patch on its own channel), "occluded" (its own
    /// spring, covered by incoherent speckle for frames
    /// 160..280). The driver is a plain band window.
    fn carrier_scene(count: usize, part: &str) -> GrayFrames {
        use std::f64::consts::PI;
        // The carrier texture: soft blobs fixed in carrier
        // space (a rigid field translating on c(t)), precomputed
        // once on a canvas taller than the frame and sampled at
        // (x, y - c). Smooth analytic bands are not used for the
        // carrier: a periodic texture lets a match slip a full
        // period and still correlate, and a shallow sinusoidal
        // peak lets cells wander -- fixture pathologies the
        // photographic carrier of the real scenes does not have.
        let canvas_h = SIZE + 16;
        let mut canvas = vec![0.0_f64; SIZE * canvas_h];
        let mut blobs: Vec<(f64, f64, f64)> = Vec::new();
        for gy in 0..8_i64 {
            for gx in 0..8_i64 {
                let h = (gx as u64)
                    .wrapping_mul(73856093)
                    ^ (gy as u64).wrapping_mul(19349663)
                    ^ 0x9e3779b9_u64;
                let bx = 6.0 + gx as f64 * 12.0 + (h % 7) as f64;
                let by = 6.0 + gy as f64 * 12.0 + ((h >> 4) % 7) as f64;
                let amp = 34.0 + (h % 5) as f64 * 11.0;
                blobs.push((bx, by, if (h >> 8) % 2 == 0 { amp } else { -0.7 * amp }));
            }
        }
        for cy in 0..canvas_h {
            for cx in 0..SIZE {
                let (fx, fy) = (cx as f64, cy as f64 - 8.0);
                let mut v = 105.0 + 15.0 * (fy * 0.45 + fx * 0.11).sin();
                for (bx, by, a) in &blobs {
                    let d2 = (fx - bx).powi(2) + (fy - by).powi(2);
                    v += a * (-d2 / 18.0).exp();
                }
                // Per-pixel grain, fixed in carrier space: soft
                // blobs alone leave the correlation peak too
                // flat for a sub-pixel read (a pure-blob cell
                // reads as static), which is a fixture pathology
                // -- photographic carrier texture has grain.
                let g = (cx as u64).wrapping_mul(2246822519)
                    ^ (cy as u64).wrapping_mul(3266489917);
                v += (g % 41) as f64 - 20.0;
                canvas[cy * SIZE + cx] = v;
            }
        }
        let carrier_at = |fx: f64, fy: f64, c: f64| -> f64 {
            let sy = (fy - c + 8.0).clamp(0.0, (canvas_h - 2) as f64);
            let y0 = sy.floor() as usize;
            let f = sy - y0 as f64;
            let x = (fx as usize).min(SIZE - 1);
            canvas[y0 * SIZE + x] * (1.0 - f) + canvas[(y0 + 1) * SIZE + x] * f
        };
        let mut data = Vec::with_capacity(SIZE * SIZE * count);
        for i in 0..count {
            let c = 3.0 * (2.0 * PI * i as f64 / 240.0).sin();
            let own = 5.0 * (2.0 * PI * i as f64 / 150.0).sin();
            let interior = match part {
                "glued" => c,
                "slower" => 0.5 * c,
                _ => c + own,
            };
            let occluded = part == "occluded" && (160..280).contains(&i);
            for y in 0..SIZE {
                for x in 0..SIZE {
                    let (fx, fy) = (x as f64, y as f64);
                    let mut v = carrier_at(fx, fy, c);
                    if part == "absent" {
                        // The unrelated patch fills most of its
                        // sub-window cell: a small patch in a
                        // large cell leaves the cell's track on
                        // the carrier texture showing through
                        // around it, and there is no distinct
                        // channel to find.
                        let d = 2.5 * (2.0 * PI * i as f64 / 170.0 + 1.0).sin();
                        let (u, pv) = (fx - 26.0, fy - 26.0 - d);
                        let alpha = ((9.0 - u.abs().max(pv.abs())) / 2.0).clamp(0.0, 1.0);
                        let mut p = 105.0 + 45.0 / (1.0 + (-(pv + 0.7 * u) / 1.2).exp());
                        p -= 35.0 * (-(((u - 2.0).powi(2) + (pv - 2.0).powi(2)) / 6.0)).exp();
                        v = v * (1.0 - alpha) + p * alpha;
                    } else {
                        let (u, vv) = (fx - 48.0, fy - 48.0 - c);
                        let r = (u * u + vv * vv).sqrt();
                        if r <= 20.0 {
                            if r > 18.0 {
                                v = 205.0;
                            } else {
                                let pv = fy - 48.0 - interior;
                                v = 118.0
                                    + 6.0 * (u * 0.2 + 0.7).sin()
                                    + 4.0 * (pv * 0.2).cos()
                                    + 50.0 / (1.0 + (-(pv + 0.8 * u) / 3.0).exp())
                                    + 50.0 * (-(((u - 0.25 * pv - 3.0) / 3.5).powi(2))).exp()
                                    - 40.0
                                        * (-(((u - 4.0).powi(2) + (pv - 8.0).powi(2)) / 12.0))
                                            .exp();
                            }
                        }
                    }
                    if occluded && (30..66).contains(&x) && (30..66).contains(&y) {
                        // Incoherent cover: per-pixel, per-frame
                        // hash noise over the disc's interior, so
                        // no displacement matches it two frames
                        // running (blocky speckle games the
                        // best-of-search maximum instead).
                        let h = (x as u64)
                            .wrapping_mul(73856093)
                            ^ (y as u64).wrapping_mul(19349663)
                            ^ (i as u64).wrapping_mul(83492791);
                        v = 90.0 + (h % 101) as f64;
                    }
                    data.push(v.round().clamp(0.0, 255.0) as u8);
                }
            }
        }
        GrayFrames {
            width: SIZE,
            height: SIZE,
            fps: 60.0,
            data,
        }
    }

    fn carrier_doc() -> RoiDoc {
        doc(
            vec![
                roi("torso", "primary", 2, 2, "y"),
                roi_with_basis("bell", "small_target", 15, 15, 66, 66),
            ],
            Some("torso"),
        )
    }

    #[test]
    fn own_channel_target_is_measured() {
        let frames = carrier_scene(240, "own");
        let out = measure(&frames, &carrier_doc()).unwrap();
        let bell = &out["regions"]["bell"];
        assert!(bell.get("reliability").is_none(), "{bell}");
        let coupling = &out["coupling"]["secondaries"]["bell"];
        assert_eq!(coupling["verdict"], "measured", "{coupling}");
        let ratio = coupling["amplitude_ratio"].as_f64().unwrap();
        assert!(ratio > 1.2, "own-channel ratio {ratio}");
    }

    #[test]
    fn glued_target_is_a_certified_one() {
        // The anti-lazy-cure control (C-05's b320): the part is
        // present and rides its carrier exactly, so its coupling
        // truly is 1.0 — and it must come back measured. A
        // refusal keyed on the reported value, rather than on
        // the track's certification, fails here.
        let frames = carrier_scene(240, "glued");
        let out = measure(&frames, &carrier_doc()).unwrap();
        let bell = &out["regions"]["bell"];
        assert!(bell.get("reliability").is_none(), "{bell}");
        let coupling = &out["coupling"]["secondaries"]["bell"];
        assert_eq!(coupling["verdict"], "measured", "{coupling}");
        let ratio = coupling["amplitude_ratio"].as_f64().unwrap();
        assert!((0.9..=1.1).contains(&ratio), "glued ratio {ratio}");
    }

    #[test]
    fn slower_target_is_refused_as_carrier_ambiguous() {
        // C-05's b160: the part moves at half the carrier's
        // gain; the selection hands the region a carrier
        // sub-window and a plausible ratio near 1.0. The window
        // holds the part's own channel, unmeasured — the
        // coupling is refused by name, not reported.
        let frames = carrier_scene(240, "slower");
        let out = measure(&frames, &carrier_doc()).unwrap();
        let bell = &out["regions"]["bell"];
        assert_eq!(
            bell["reliability"]["verdict"], "carrier_ambiguous",
            "{bell}"
        );
        assert!(bell["holds"]["held_fraction_of_time"].is_null(), "{bell}");
        assert!(bell["oscillation"]["period_ms"].is_null(), "{bell}");
        let coupling = &out["coupling"]["secondaries"]["bell"];
        assert_eq!(coupling["verdict"], "carrier_ambiguous", "{coupling}");
        assert!(coupling["amplitude_ratio"].is_null(), "{coupling}");
        assert!(coupling["lag_ms"].is_null(), "{coupling}");
    }

    #[test]
    fn absent_target_is_refused_as_carrier_ambiguous() {
        // C-05's gone: no part in the window at all — the
        // carrier and one unrelated channel. Same refusal: the
        // measured channel cannot be certified as the part's.
        let frames = carrier_scene(240, "absent");
        let out = measure(&frames, &carrier_doc()).unwrap();
        let bell = &out["regions"]["bell"];
        assert_eq!(
            bell["reliability"]["verdict"], "carrier_ambiguous",
            "{bell}"
        );
        let coupling = &out["coupling"]["secondaries"]["bell"];
        assert_eq!(coupling["verdict"], "carrier_ambiguous", "{coupling}");
        assert!(coupling["amplitude_ratio"].is_null(), "{coupling}");
    }

    #[test]
    fn occluded_target_is_refused_as_target_lost() {
        // C-05's hidden: locked, covered for two seconds, never
        // certified again. The refusal names the loss; the
        // quantities spanning it are not reported.
        let frames = carrier_scene(480, "occluded");
        let out = measure(&frames, &carrier_doc()).unwrap();
        let bell = &out["regions"]["bell"];
        assert_eq!(bell["reliability"]["verdict"], "target_lost", "{bell}");
        let coupling = &out["coupling"]["secondaries"]["bell"];
        assert_eq!(coupling["verdict"], "target_lost", "{coupling}");
        assert!(coupling["amplitude_ratio"].is_null(), "{coupling}");
    }

    #[test]
    fn flat_target_is_refused_as_target_not_found() {
        // C-05's flat: no lockable content in the window. The
        // region is refused by name, and its coupling no longer
        // reports "measured" over a track of nothing (the
        // pre-cure flat coupling read lag 483 ms, ratio 0.0,
        // verdict measured, against its own region's
        // unreliable label). The flat area is painted past the
        // window's edges: a flat rectangle the size of the
        // window would hand the tracker its own border as a
        // static target, which is a fixture artefact, not the
        // regime.
        let mut frames = carrier_scene(240, "glued");
        let stride = SIZE * SIZE;
        for i in 0..240 {
            for y in 11..85 {
                for x in 11..85 {
                    frames.data[i * stride + y * SIZE + x] = 150;
                }
            }
        }
        let out = measure(&frames, &carrier_doc()).unwrap();
        let bell = &out["regions"]["bell"];
        assert_eq!(
            bell["reliability"]["verdict"], "target_not_found",
            "{bell}"
        );
        let coupling = &out["coupling"]["secondaries"]["bell"];
        assert_eq!(coupling["verdict"], "target_not_found", "{coupling}");
        assert!(coupling["amplitude_ratio"].is_null(), "{coupling}");
    }

    #[test]
    fn holds_are_counted_on_every_frame_not_on_kept_samples() {
        // One sample step spans two repeated frames and a
        // moving arrival; the next is a held arrival. Counted
        // on every frame, 3 of the 4 frame steps are held
        // (0.75) and the repeated frames are frozen steps;
        // sample-step accounting charged the whole first span
        // to the arrival and read 0.25.
        let samples = Samples {
            index: vec![0, 3, 4],
            container_fps: 50.0,
            frame_ms: None,
            duplicate_frames: 2,
            capture_dup_runs: vec![2],
            hold_runs_frames: Vec::new(),
        };
        let out = holds(&[0.0, 5.0, 5.0], &[false, false], &samples);
        assert_eq!(out["held_fraction_of_time"], 0.75, "{out}");
        assert_eq!(out["frozen_held_steps"], 2, "{out}");
        assert_eq!(out["living_held_steps"], 1, "{out}");
        // The same scene measured from one frame later reads
        // the same: the pre-cure accounting flipped verdicts on
        // exactly this shift (the C-05 bell read 0.331 from
        // frame 0 and 0.453 from frame 2).
        let shifted = Samples {
            index: vec![1, 4, 5],
            container_fps: 50.0,
            frame_ms: None,
            duplicate_frames: 2,
            capture_dup_runs: vec![2],
            hold_runs_frames: Vec::new(),
        };
        let out = holds(&[0.0, 5.0, 5.0], &[false, false], &shifted);
        assert_eq!(out["held_fraction_of_time"], 0.75, "{out}");
    }

}
