//! Pure feature mathematics for the animation-technique census
//! (anim-census lane, 2026-12-03). Everything here is a function
//! of decoded gray frames or of a time series: no IO, no clock,
//! no randomness — the same bytes in give the same numbers out,
//! which is what makes the census twin-run deterministic.
//!
//! The feature set was selected by measurement against three
//! known-provenance controls (a sparse-authored MMD-class dance
//! render, a dense pose-estimation render of the same dance, and
//! a code-authored clip render). Statistics that inverted or tied
//! across the controls — mask-centroid differentials, post-accent
//! settle ratios, affine warp residuals, energy-envelope lag —
//! were rejected and are not reinvented here; the surviving
//! features are the ones with wide, explainable margins.

/// Mean-abs-diff below this reads as a held frame (codec noise
/// on a downscaled gray decode sits well under it; authored holds
/// and estimator gap-holds sit at it).
pub const HELD_EPS: f32 = 0.35;
/// Mean-abs-diff below this reads as an exact duplicate frame.
pub const DUP_EPS: f32 = 0.02;
/// Mean-abs-diff above this is a cut, not a move.
pub const CUT_EPS: f32 = 25.0;
/// |frame - median background| above this is subject.
pub const MASK_TAU: f32 = 18.0;

/// Decoded gray8 frames at one scale, native frame rate.
pub struct GrayFrames {
    pub width: usize,
    pub height: usize,
    pub fps: f64,
    pub data: Vec<u8>,
}

impl GrayFrames {
    pub fn len(&self) -> usize {
        if self.width == 0 || self.height == 0 {
            return 0;
        }
        self.data.len() / (self.width * self.height)
    }

    pub fn frame(&self, index: usize) -> &[u8] {
        let stride = self.width * self.height;
        &self.data[index * stride..(index + 1) * stride]
    }
}

/// Per-frame subject geometry from the median-background mask.
pub struct SubjectSeries {
    pub top: Vec<f32>,
    pub bot: Vec<f32>,
    pub left: Vec<f32>,
    pub right: Vec<f32>,
    pub area_frac: Vec<f32>,
    /// Mask pixel count per row, per frame (row_mass[frame][row]).
    pub row_mass: Vec<Vec<f32>>,
}

/// Mean absolute pixel difference between consecutive frames.
pub fn motion_series(frames: &GrayFrames) -> Vec<f32> {
    let n = frames.len();
    let mut out = Vec::with_capacity(n.saturating_sub(1));
    for i in 0..n.saturating_sub(1) {
        let a = frames.frame(i);
        let b = frames.frame(i + 1);
        let mut sum: u64 = 0;
        for (x, y) in a.iter().zip(b.iter()) {
            sum += (*x as i32 - *y as i32).unsigned_abs() as u64;
        }
        out.push(sum as f32 / a.len().max(1) as f32);
    }
    out
}

pub struct HeldStats {
    pub held_frac: f32,
    pub max_run: usize,
    pub dup_frac: f32,
}

pub fn held_stats(diffs: &[f32]) -> HeldStats {
    if diffs.is_empty() {
        return HeldStats {
            held_frac: 0.0,
            max_run: 0,
            dup_frac: 0.0,
        };
    }
    let held = diffs.iter().filter(|d| **d < HELD_EPS).count();
    let dup = diffs.iter().filter(|d| **d < DUP_EPS).count();
    let mut max_run = 0_usize;
    let mut run = 0_usize;
    for d in diffs {
        if *d < HELD_EPS {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 0;
        }
    }
    HeldStats {
        held_frac: held as f32 / diffs.len() as f32,
        max_run,
        dup_frac: dup as f32 / diffs.len() as f32,
    }
}

pub fn cut_count(diffs: &[f32]) -> usize {
    diffs.iter().filter(|d| **d > CUT_EPS).count()
}

/// Per-pixel median over at most `samples` spread frames.
pub fn background(frames: &GrayFrames, samples: usize) -> Vec<u8> {
    let n = frames.len();
    let stride = frames.width * frames.height;
    if n == 0 {
        return vec![];
    }
    let take = samples.min(n);
    let mut picks: Vec<usize> = (0..take).map(|k| k * n / take.max(1)).collect::<Vec<_>>();
    picks.dedup();
    let mut out = vec![0_u8; stride];
    let mut column: Vec<u8> = Vec::with_capacity(picks.len());
    for px in 0..stride {
        column.clear();
        for &fi in &picks {
            column.push(frames.data[fi * stride + px]);
        }
        let mid = column.len() / 2;
        column.select_nth_unstable(mid);
        out[px] = column[mid];
    }
    out
}

/// Subject geometry per frame. Rows/cols with no subject mass
/// repeat the previous frame's extent (frame 0 falls back to the
/// full frame), so the series never carries NaNs.
pub fn subject_series(frames: &GrayFrames, bg: &[u8]) -> SubjectSeries {
    let n = frames.len();
    let (w, h) = (frames.width, frames.height);
    let mut series = SubjectSeries {
        top: vec![0.0; n],
        bot: vec![(h - 1) as f32; n],
        left: vec![0.0; n],
        right: vec![(w - 1) as f32; n],
        area_frac: vec![0.0; n],
        row_mass: Vec::with_capacity(n),
    };
    for i in 0..n {
        let frame = frames.frame(i);
        let mut rows = vec![0_f32; h];
        let mut cols = vec![0_f32; w];
        let mut area = 0_f32;
        for y in 0..h {
            for x in 0..w {
                let d = (frame[y * w + x] as f32 - bg[y * w + x] as f32).abs();
                if d > MASK_TAU {
                    rows[y] += 1.0;
                    cols[x] += 1.0;
                    area += 1.0;
                }
            }
        }
        series.area_frac[i] = area / (w * h).max(1) as f32;
        let find = |mass: &[f32], prev: f32| -> (f32, f32) {
            let first = mass.iter().position(|m| *m > 0.0);
            let last = mass.iter().rposition(|m| *m > 0.0);
            match (first, last) {
                (Some(f), Some(l)) => (f as f32, l as f32),
                _ => (prev, prev),
            }
        };
        let (t, b) = find(&rows, if i > 0 { series.top[i - 1] } else { 0.0 });
        let (l, r) = find(&cols, if i > 0 { series.left[i - 1] } else { 0.0 });
        series.top[i] = t;
        series.bot[i] = b.max(t);
        series.left[i] = l;
        series.right[i] = r.max(l);
        series.row_mass.push(rows);
    }
    series.top = smooth5(&series.top);
    series.bot = smooth5(&series.bot);
    series.left = smooth5(&series.left);
    series.right = smooth5(&series.right);
    series
}

pub fn smooth5(series: &[f32]) -> Vec<f32> {
    if series.len() < 5 {
        return series.to_vec();
    }
    let mut out = Vec::with_capacity(series.len());
    for i in 0..series.len() {
        let lo = i.saturating_sub(2);
        let hi = (i + 2).min(series.len() - 1);
        let window = &series[lo..=hi];
        out.push(window.iter().sum::<f32>() / window.len() as f32);
    }
    out
}

/// Centroid-Y of mask mass inside the extent band [f0, f1].
pub fn band_centroid_y(subject: &SubjectSeries, f0: f32, f1: f32) -> Vec<f32> {
    let n = subject.top.len();
    let mut out = vec![0.0_f32; n];
    for i in 0..n {
        let ext = (subject.bot[i] - subject.top[i]).max(1.0);
        let r0 = (subject.top[i] + f0 * ext) as usize;
        let r1 = ((subject.top[i] + f1 * ext) as usize).min(subject.row_mass[i].len());
        let mut mass = 0.0_f32;
        let mut weighted = 0.0_f32;
        for (offset, m) in subject.row_mass[i][r0.min(r1)..r1].iter().enumerate() {
            mass += *m;
            weighted += *m * (r0 + offset) as f32;
        }
        out[i] = if mass > 10.0 {
            weighted / mass
        } else if i > 0 {
            out[i - 1]
        } else {
            subject.top[i]
        };
    }
    out
}

/// Subject extent (height) series.
pub fn extent_series(subject: &SubjectSeries) -> Vec<f32> {
    subject
        .top
        .iter()
        .zip(subject.bot.iter())
        .map(|(t, b)| (b - t).max(1.0))
        .collect()
}

/// Motion energy (mean abs diff) inside fixed rows [r0, r1).
pub fn band_energy(frames: &GrayFrames, r0: usize, r1: usize) -> Vec<f32> {
    let n = frames.len();
    let (w, h) = (frames.width, frames.height);
    let r1 = r1.min(h);
    let r0 = r0.min(r1);
    let mut out = Vec::with_capacity(n.saturating_sub(1));
    for i in 0..n.saturating_sub(1) {
        let a = frames.frame(i);
        let b = frames.frame(i + 1);
        let mut sum: u64 = 0;
        let mut count: u64 = 0;
        for y in r0..r1 {
            for x in 0..w {
                sum += (a[y * w + x] as i32 - b[y * w + x] as i32).unsigned_abs() as u64;
                count += 1;
            }
        }
        out.push(sum as f32 / count.max(1) as f32);
    }
    out
}

pub struct JerkStats {
    pub top5_share: f32,
    pub ac_peak: f32,
    pub ac_lag_frames: usize,
    pub ac_lag_ms: f64,
}

/// Jerk structure of the motion series: how concentrated the
/// |second difference| is, and whether it recurs periodically
/// (authored keying) or only at filter-window lags (estimation
/// cleanup residue).
#[cfg(test)]
pub fn jerk_stats(diffs: &[f32], fps: f64) -> JerkStats {
    let times: Vec<f64> = (0..=diffs.len()).map(|i| i as f64 / fps).collect();
    jerk_stats_timed(diffs, &times)
}

/// Median presentation interval (seconds) between samples `lag`
/// apart on a presentation-time clock; `None` when the clock has
/// too few samples for the lag. Spans grow elementwise with the
/// lag, so the median is non-decreasing in the lag.
fn median_lag_interval(times_s: &[f64], lag: usize) -> Option<f64> {
    if lag == 0 || times_s.len() <= lag {
        return None;
    }
    let mut spans: Vec<f64> = (0..times_s.len() - lag)
        .map(|i| times_s[i + lag] - times_s[i])
        .collect();
    let mid = spans.len() / 2;
    spans.select_nth_unstable_by(mid, |a, b| a.total_cmp(b));
    Some(spans[mid])
}

/// The largest frame lag whose median presentation interval is at
/// most `seconds` — the time-true form of a lag bound a nominal
/// rate used to supply. Never below 1.
pub fn lag_within_seconds(times_s: &[f64], seconds: f64) -> usize {
    let mut best = 1_usize;
    let mut lag = 1_usize;
    while let Some(span) = median_lag_interval(times_s, lag) {
        if span <= seconds {
            best = lag;
            lag += 1;
        } else {
            break;
        }
    }
    best
}

/// Jerk structure on a presentation-time clock. `times_s` carries
/// one presentation time per FRAME (the diffs carry one entry per
/// frame pair). The autocorrelation searches the lags whose median
/// presentation interval falls in the same 0.25..1.2 s key-spacing
/// band the nominal path approximates from the declared rate, and
/// the peak lag is reported in ms as well as frames. A variable-rate
/// source is therefore searched on the clock it actually ran at,
/// never on the container's declared average.
pub fn jerk_stats_timed(diffs: &[f32], times_s: &[f64]) -> JerkStats {
    let mut out = JerkStats {
        top5_share: 0.0,
        ac_peak: 0.0,
        ac_lag_frames: 0,
        ac_lag_ms: 0.0,
    };
    if diffs.len() < 8 || times_s.len() != diffs.len() + 1 {
        return out;
    }
    let jerk: Vec<f32> = diffs
        .windows(3)
        .map(|w| (w[2] - 2.0 * w[1] + w[0]).abs())
        .collect();
    let total: f32 = jerk.iter().sum();
    let mut sorted = jerk.clone();
    sorted.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
    let top_n = (sorted.len() / 20).max(1);
    let top_sum: f32 = sorted.iter().take(top_n).sum();
    out.top5_share = if total > 0.0 { top_sum / total } else { 0.0 };
    // Autocorrelation over the key-spacing lags the source clock
    // admits (a 2-frame floor at any clock, as on the nominal path).
    let mean = jerk.iter().sum::<f32>() / jerk.len() as f32;
    let centered: Vec<f32> = jerk.iter().map(|j| j - mean).collect();
    let denom: f32 = centered.iter().map(|c| c * c).sum();
    if denom > 0.0 {
        for lag in 2..centered.len() {
            let Some(span) = median_lag_interval(times_s, lag) else {
                break;
            };
            if span < 0.25 - 1e-9 {
                continue;
            }
            if span > 1.2 - 1e-9 {
                break;
            }
            let mut num = 0.0_f32;
            for i in 0..centered.len() - lag {
                num += centered[i] * centered[i + lag];
            }
            let ac = num / denom;
            if ac > out.ac_peak {
                out.ac_peak = ac;
                out.ac_lag_frames = lag;
                out.ac_lag_ms = span * 1000.0;
            }
        }
    }
    out
}

/// Least-squares sin/cos fit R^2 of a series at `bpm`, after a
/// linear detrend. R^2 of the fit against the detrended series.
#[cfg(test)]
pub fn beat_fit_r2(series: &[f32], fps: f64, bpm: f64) -> f64 {
    let times: Vec<f64> = (0..series.len()).map(|i| i as f64 / fps).collect();
    beat_fit_r2_timed(series, &times, bpm)
}

/// Least-squares sin/cos fit R^2 of a series at `bpm`, sampled at
/// the given presentation times (seconds): the detrend and the
/// phase both read the source clock, so a beat keeps its true
/// frequency through a rate change.
pub fn beat_fit_r2_timed(series: &[f32], times_s: &[f64], bpm: f64) -> f64 {
    let n = series.len();
    if n < 30 || times_s.len() != n {
        return 0.0;
    }
    // Linear detrend against time.
    let (mut sx, mut sy) = (0.0_f64, 0.0_f64);
    for (t, v) in times_s.iter().zip(series.iter()) {
        sx += t;
        sy += *v as f64;
    }
    let nf = n as f64;
    let mean_x = sx / nf;
    let mean_y = sy / nf;
    let mut sxx = 0.0_f64;
    let mut sxy = 0.0_f64;
    for (t, v) in times_s.iter().zip(series.iter()) {
        sxx += (t - mean_x).powi(2);
        sxy += (t - mean_x) * (*v as f64 - mean_y);
    }
    let slope = if sxx > 0.0 { sxy / sxx } else { 0.0 };
    let detrended: Vec<f64> = series
        .iter()
        .zip(times_s.iter())
        .map(|(v, t)| *v as f64 - (mean_y + slope * (t - mean_x)))
        .collect();
    let energy: f64 = detrended.iter().map(|v| v * v).sum();
    if energy <= 0.0 {
        return 0.0;
    }
    // Normal equations for [sin, cos] at the beat frequency.
    let omega = 2.0 * std::f64::consts::PI * (bpm / 60.0);
    let (mut ss, mut cc, mut sc, mut ys, mut yc) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for (t, v) in times_s.iter().zip(detrended.iter()) {
        let phase = omega * t;
        let (sn, cs) = (phase.sin(), phase.cos());
        ss += sn * sn;
        cc += cs * cs;
        sc += sn * cs;
        ys += v * sn;
        yc += v * cs;
    }
    let det = ss * cc - sc * sc;
    if det.abs() < 1e-12 {
        return 0.0;
    }
    let a = (ys * cc - yc * sc) / det;
    let b = (yc * ss - ys * sc) / det;
    let fit_energy = a * ys + b * yc;
    (fit_energy / energy).clamp(0.0, 1.0)
}

pub struct GrooveResult {
    pub best_r2: f32,
    pub bpm: f64,
    pub sharpness: f32,
    pub windows_scored: usize,
}

/// Groove scan: sliding 3 s windows over full-body-observable
/// spans; per window, the sin/cos fit R² over 100..=200 BPM on
/// the hip-band centroid-Y and the extent series. The score is
/// a CONSISTENCY statistic, not a max: for each BPM, the upper
/// quartile (q75) of R² across all scored windows; the groove
/// reading is the best BPM's q75 (refined at 0.5 BPM steps),
/// and sharpness is that q75 against the scan's mean q75. A
/// dedicated groove channel locks a whole SECTION of windows
/// to the same beat, so its q75 stays high; phrase leakage wins
/// scattered single windows at scattered BPMs and its q75
/// collapses. (Two earlier forms were measured and rejected on
/// the controls: max-over-windows read leakage on the dense-
/// estimation control at R² 0.28; the whole-clip median read
/// the authored control's sectional groove at 0.085.)
#[cfg(test)]
pub fn groove_scan(hip_y: &[f32], extent: &[f32], fps: f64, observable: &[bool]) -> GrooveResult {
    let times: Vec<f64> = (0..hip_y.len()).map(|i| i as f64 / fps).collect();
    groove_scan_timed(hip_y, extent, &times, observable)
}

/// Groove scan on a presentation-time clock: windows span 3.0 s of
/// presentation time and start on 0.5 s marks of the source clock,
/// and every window's beat fit reads the true sample times. A
/// variable-rate source keeps its groove through a rate change
/// instead of losing the window arithmetic to the declared rate.
pub fn groove_scan_timed(
    hip_y: &[f32],
    extent: &[f32],
    times_s: &[f64],
    observable: &[bool],
) -> GrooveResult {
    let mut result = GrooveResult {
        best_r2: 0.0,
        bpm: 0.0,
        sharpness: 0.0,
        windows_scored: 0,
    };
    let n = hip_y.len();
    if n == 0 || times_s.len() != n || extent.len() != n || observable.len() != n {
        return result;
    }
    if times_s[n - 1] - times_s[0] < 3.0 {
        return result;
    }
    // Window starts on 0.5 s marks of the source clock; a window
    // holds every frame within 3.0 s of its start and must itself
    // span the full 3.0 s (the last frame proves coverage).
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let mut mark = times_s[0];
    let last_start_mark = times_s[n - 1] - 3.0;
    while mark <= last_start_mark + 1e-9 {
        let start = times_s.partition_point(|t| *t < mark);
        if start < n && starts.last().map(|&(s0, _)| s0) != Some(start) {
            let end = times_s.partition_point(|t| *t <= times_s[start] + 3.0);
            if end > start && times_s[end - 1] - times_s[start] >= 3.0 - 1e-6 {
                let obs = observable[start..end].iter().filter(|o| **o).count();
                if obs * 5 >= (end - start) * 4 {
                    starts.push((start, end));
                }
            }
        }
        mark += 0.5;
    }
    result.windows_scored = starts.len();
    if starts.is_empty() {
        return result;
    }
    // Upper-quartile R² across windows for one BPM (max of the
    // two series per window): a BPM must win strongly in at
    // least a quarter of the windows to score.
    let q75_r2_at = |bpm: f64| -> f64 {
        let mut values: Vec<f64> = starts
            .iter()
            .map(|&(s0, e0)| {
                let hip = beat_fit_r2_timed(&hip_y[s0..e0], &times_s[s0..e0], bpm);
                let ext = beat_fit_r2_timed(&extent[s0..e0], &times_s[s0..e0], bpm);
                hip.max(ext)
            })
            .collect();
        values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        values[(3 * values.len() / 4).min(values.len() - 1)]
    };
    let mut grid: Vec<(f64, f64)> = Vec::new();
    let mut bpm = 100.0;
    while bpm <= 200.0 {
        grid.push((bpm, q75_r2_at(bpm)));
        bpm += 2.0;
    }
    let (mut best_bpm, mut best_med) =
        grid.iter().copied().fold(
            (0.0, f64::MIN),
            |acc, item| if item.1 > acc.1 { item } else { acc },
        );
    // Refine the peak at 0.5 BPM steps.
    let mut probe = best_bpm - 2.0;
    while probe <= best_bpm + 2.0 {
        if probe >= 60.0 {
            let med = q75_r2_at(probe);
            if med > best_med {
                best_med = med;
                best_bpm = probe;
            }
        }
        probe += 0.5;
    }
    let floor = (grid.iter().map(|(_, m)| m).sum::<f64>() / grid.len() as f64).max(0.01);
    result.best_r2 = best_med as f32;
    result.bpm = best_bpm;
    result.sharpness = (best_med / floor) as f32;
    result
}

/// Max Pearson correlation of `region` against `driver` over
/// lags 0..=max_lag (region at or after the driver).
pub fn coupling(region: &[f32], driver: &[f32], max_lag: usize) -> f32 {
    let n = region.len().min(driver.len());
    if n < 40 {
        return 0.0;
    }
    let mut best = f32::MIN;
    for lag in 0..=max_lag {
        if n <= lag + 10 {
            break;
        }
        let a = &region[lag..n];
        let b = &driver[0..n - lag];
        let ma = a.iter().sum::<f32>() / a.len() as f32;
        let mb = b.iter().sum::<f32>() / b.len() as f32;
        let (mut num, mut da, mut db) = (0.0_f32, 0.0_f32, 0.0_f32);
        for (x, y) in a.iter().zip(b.iter()) {
            num += (x - ma) * (y - mb);
            da += (x - ma).powi(2);
            db += (y - mb).powi(2);
        }
        let corr = if da > 0.0 && db > 0.0 {
            num / (da.sqrt() * db.sqrt())
        } else {
            0.0
        };
        best = best.max(corr);
    }
    if best == f32::MIN { 0.0 } else { best }
}

pub struct ShadingStats {
    pub dominant_levels: usize,
    pub flat_block_frac: f32,
    pub palette_q16: usize,
}

/// Shading structure inside the subject bbox: dominant luma
/// levels (banding), flat 8x8-block fraction, coarse palette.
pub fn shading_stats(frames: &GrayFrames, subject: &SubjectSeries) -> ShadingStats {
    let n = frames.len();
    let (w, h) = (frames.width, frames.height);
    if n == 0 {
        return ShadingStats {
            dominant_levels: 0,
            flat_block_frac: 0.0,
            palette_q16: 0,
        };
    }
    let median = |v: &[f32]| -> f32 {
        let mut s = v.to_vec();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        s[s.len() / 2]
    };
    let (mt, mb) = (median(&subject.top), median(&subject.bot));
    let (ml, mr) = (median(&subject.left), median(&subject.right));
    let (r0, r1) = ((mt as usize).min(h), ((mb as usize) + 1).min(h));
    let (c0, c1) = ((ml as usize).min(w), ((mr as usize) + 1).min(w));
    let mut hist = [0_u64; 256];
    let mut palette = [false; 4096];
    let take = 30.min(n);
    for k in 0..take {
        let frame = frames.frame(k * n / take.max(1));
        for y in r0..r1 {
            for x in c0..c1 {
                let v = frame[y * w + x];
                hist[v as usize] += 1;
                palette[(v as usize) >> 4] = true;
            }
        }
    }
    let total: u64 = hist.iter().sum();
    let dominant = (1..255)
        .filter(|&i| {
            hist[i] > hist[i - 1]
                && hist[i] >= hist[i + 1]
                && total > 0
                && (hist[i] as f64) > 0.01 * total as f64
        })
        .count();
    // Flat blocks on the middle frame.
    let mid = frames.frame(n / 2);
    let (mut blocks, mut flat) = (0_u64, 0_u64);
    let mut by = r0;
    while by + 8 <= r1 {
        let mut bx = c0;
        while bx + 8 <= c1 {
            let mut mean = 0.0_f32;
            for y in by..by + 8 {
                for x in bx..bx + 8 {
                    mean += mid[y * w + x] as f32;
                }
            }
            mean /= 64.0;
            let mut var = 0.0_f32;
            for y in by..by + 8 {
                for x in bx..bx + 8 {
                    var += (mid[y * w + x] as f32 - mean).powi(2);
                }
            }
            blocks += 1;
            if (var / 64.0).sqrt() < 2.0 {
                flat += 1;
            }
            bx += 8;
        }
        by += 8;
    }
    ShadingStats {
        dominant_levels: dominant,
        flat_block_frac: if blocks > 0 {
            flat as f32 / blocks as f32
        } else {
            0.0
        },
        palette_q16: palette.iter().filter(|p| **p).count(),
    }
}

/// Global translation between consecutive frames by SAD search
/// on 2x-downscaled frames, shifts in [-6, 6] at half scale.
pub fn global_shifts(frames: &GrayFrames) -> Vec<(i32, i32)> {
    let n = frames.len();
    let (w, h) = (frames.width / 2, frames.height / 2);
    if n < 2 || w < 16 || h < 16 {
        return vec![(0, 0); n.saturating_sub(1)];
    }
    let down = |index: usize| -> Vec<u8> {
        let f = frames.frame(index);
        let mut out = vec![0_u8; w * h];
        for y in 0..h {
            for x in 0..w {
                let s = f[(2 * y) * frames.width + 2 * x] as u32
                    + f[(2 * y) * frames.width + 2 * x + 1] as u32
                    + f[(2 * y + 1) * frames.width + 2 * x] as u32
                    + f[(2 * y + 1) * frames.width + 2 * x + 1] as u32;
                out[y * w + x] = (s / 4) as u8;
            }
        }
        out
    };
    // Sampled for bound: every 2nd frame, shifts in [-4, 4],
    // SAD over every 2nd pixel of the interior. The camera
    // verdict needs the path's character, not per-frame exacts.
    let mut out = Vec::with_capacity(n / 2);
    let mut prev = down(0);
    let mut i = 2;
    while i < n {
        let cur = down(i);
        let (mut best, mut bx, mut by) = (u64::MAX, 0_i32, 0_i32);
        for dy in -4..=4_i32 {
            for dx in -4..=4_i32 {
                let mut sad = 0_u64;
                let mut y = 8;
                while y < h - 8 {
                    let mut x = 8;
                    while x < w - 8 {
                        let px = (x as i32 + dx).clamp(0, w as i32 - 1) as usize;
                        let py = (y as i32 + dy).clamp(0, h as i32 - 1) as usize;
                        sad += (cur[y * w + x] as i32 - prev[py * w + px] as i32).unsigned_abs()
                            as u64;
                        x += 2;
                    }
                    y += 2;
                }
                if sad < best {
                    best = sad;
                    bx = dx;
                    by = dy;
                }
            }
        }
        out.push((bx, by));
        prev = cur;
        i += 2;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn series_from<F: Fn(usize) -> f32>(n: usize, f: F) -> Vec<f32> {
        (0..n).map(f).collect()
    }

    #[test]
    fn validation_held_stats_count_runs_and_duplicates() {
        let diffs = vec![0.0, 0.0, 0.0, 5.0, 0.1, 0.1, 9.0];
        let stats = held_stats(&diffs);
        assert_eq!(stats.max_run, 3);
        assert!((stats.dup_frac - 3.0 / 7.0).abs() < 1e-6);
        assert!((stats.held_frac - 5.0 / 7.0).abs() < 1e-6);
    }

    #[test]
    fn validation_beat_fit_finds_a_clean_sine() {
        // 150 BPM at 30 fps = 2.5 Hz; a pure bounce must fit.
        let fps = 30.0;
        let series = series_from(360, |i| {
            100.0 + 8.0 * (2.0 * std::f32::consts::PI * 2.5 * i as f32 / fps as f32).sin()
        });
        let r2 = beat_fit_r2(&series, fps, 150.0);
        assert!(r2 > 0.95, "clean sine R2 was {r2}");
        let off = beat_fit_r2(&series, fps, 122.0);
        assert!(off < 0.2, "off-beat R2 was {off}");
    }

    #[test]
    fn validation_groove_scan_separates_bounce_from_drift() {
        let fps = 30.0;
        let n = 360;
        let bounce = series_from(n, |i| {
            100.0 + 6.0 * (2.0 * std::f32::consts::PI * 2.5 * i as f32 / fps as f32).sin()
        });
        let flat = series_from(n, |i| 100.0 + (i as f32 % 7.0) * 0.01);
        let observable = vec![true; n];
        let hit = groove_scan(&bounce, &bounce, fps, &observable);
        assert!(hit.best_r2 > 0.6, "bounce R2 was {}", hit.best_r2);
        assert!((hit.bpm - 150.0).abs() <= 4.0, "bpm was {}", hit.bpm);
        let miss = groove_scan(&flat, &flat, fps, &observable);
        assert!(miss.best_r2 < 0.25, "drift R2 was {}", miss.best_r2);
    }

    #[test]
    fn validation_jerk_concentration_separates_sparse_from_dense() {
        // Sparse-authored: long smooth arcs, jerk at key bounds.
        let mut sparse: Vec<f32> = Vec::new();
        for k in 0..40 {
            let base = (k as f32 * 0.7).sin() * 3.0 + 4.0;
            for j in 0..15 {
                let t = j as f32 / 15.0;
                let ease = t * t * (3.0 - 2.0 * t);
                sparse.push(base + ease * 0.8);
            }
        }
        // Dense estimation: continuous jitter everywhere.
        let dense = series_from(600, |i| {
            4.0 + ((i * 2654435761 % 97) as f32 / 97.0 - 0.5) * 1.6
        });
        let s = jerk_stats(&sparse, 30.0);
        let d = jerk_stats(&dense, 30.0);
        assert!(
            s.top5_share > d.top5_share,
            "sparse {} vs dense {}",
            s.top5_share,
            d.top5_share
        );
    }

    #[test]
    fn validation_coupling_follows_a_delayed_driver() {
        let driver = series_from(400, |i| (i as f32 * 0.11).sin() * 5.0 + 10.0);
        let mut follower = vec![0.0_f32; 400];
        for i in 3..400 {
            follower[i] = driver[i - 3] * 0.9;
        }
        let c = coupling(&follower, &driver, 4);
        assert!(c > 0.95, "delayed coupling was {c}");
        let noise = series_from(400, |i| ((i * 7919 % 89) as f32) / 89.0);
        let cn = coupling(&noise, &driver, 4);
        assert!(cn < 0.5, "noise coupling was {cn}");
    }

    // --- Presentation-time clock (variable-rate sources) ---

    /// The VFR fixture timeline: 60 fps for 2 s, then 10 fps for
    /// 3 s — 150 frames over 5 s — and a block bobbing at exactly
    /// 2 Hz (120 BPM) in true time, sampled on that clock.
    fn vfr_fixture() -> (Vec<f64>, Vec<f32>) {
        let mut times: Vec<f64> = (0..120).map(|i| i as f64 / 60.0).collect();
        for k in 0..30 {
            times.push(2.0 + k as f64 / 10.0);
        }
        let series: Vec<f32> = times
            .iter()
            .map(|&t| 60.0 + 20.0 * (2.0 * std::f64::consts::PI * 2.0 * t).sin() as f32)
            .collect();
        (times, series)
    }

    #[test]
    fn validation_groove_timed_finds_the_beat_on_a_variable_clock() {
        let (times, series) = vfr_fixture();
        let observable = vec![true; series.len()];
        let hit = groove_scan_timed(&series, &series, &times, &observable);
        assert!(hit.windows_scored >= 1, "windows: {}", hit.windows_scored);
        assert!(
            (hit.bpm - 120.0).abs() <= 4.0,
            "bpm was {} (truth 120)",
            hit.bpm
        );
        assert!(hit.best_r2 > 0.6, "R2 was {}", hit.best_r2);
    }

    #[test]
    fn validation_groove_nominal_clock_loses_the_beat() {
        // Control: the defect the timed clock removes. Timed by the
        // declared 60 fps, the 3 s window needs 180 frames and the
        // whole 5 s clip has 150, so the groove reads unobserved.
        let (_times, series) = vfr_fixture();
        let observable = vec![true; series.len()];
        let miss = groove_scan(&series, &series, 60.0, &observable);
        assert_eq!(miss.windows_scored, 0);
    }

    #[test]
    fn validation_groove_timed_matches_nominal_on_a_constant_clock() {
        let fps = 30.0;
        let n = 360;
        let bounce = series_from(n, |i| {
            100.0 + 6.0 * (2.0 * std::f32::consts::PI * 2.5 * i as f32 / fps as f32).sin()
        });
        let times: Vec<f64> = (0..n).map(|i| i as f64 / fps).collect();
        let observable = vec![true; n];
        let nominal = groove_scan(&bounce, &bounce, fps, &observable);
        let timed = groove_scan_timed(&bounce, &bounce, &times, &observable);
        assert!(
            (timed.bpm - nominal.bpm).abs() <= 1.0,
            "{} vs {}",
            timed.bpm,
            nominal.bpm
        );
        assert!(
            (timed.best_r2 - nominal.best_r2).abs() < 0.02,
            "{} vs {}",
            timed.best_r2,
            nominal.best_r2
        );
        assert_eq!(timed.windows_scored, nominal.windows_scored);
    }

    #[test]
    fn validation_jerk_timed_searches_the_true_clock() {
        // Jerk impulses every 5 samples on a 100 ms clock: the true
        // key spacing is 500 ms, inside the 0.25..1.2 s band.
        let diffs = series_from(300, |i| ((i / 5) % 2) as f32 * 2.0);
        let times: Vec<f64> = (0..=300).map(|i| i as f64 * 0.1).collect();
        let timed = jerk_stats_timed(&diffs, &times);
        assert_eq!(
            timed.ac_lag_frames, 5,
            "peak lag {} ms {}",
            timed.ac_lag_ms, timed.ac_peak
        );
        assert!(
            (timed.ac_lag_ms - 500.0).abs() < 1.0,
            "lag ms was {}",
            timed.ac_lag_ms
        );
        // Control: the declared-rate path (60 fps for a 10 fps
        // clock) starts its search at lag 15 and cannot see lag 5.
        let nominal = jerk_stats(&diffs, 60.0);
        assert_ne!(nominal.ac_lag_frames, 5);
    }

    #[test]
    fn validation_lag_within_seconds_reads_the_true_clock() {
        // Intervals repeat 10, 10, 30 ms: lag 6 spans exactly
        // 100 ms, lag 7 spans 110+ ms.
        let mut times = vec![0.0_f64];
        for i in 1..240 {
            let dt = [10.0, 10.0, 30.0][i % 3] / 1000.0;
            times.push(times[i - 1] + dt);
        }
        assert_eq!(lag_within_seconds(&times, 0.1), 6);
    }
}
