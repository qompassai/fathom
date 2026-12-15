//! Package validation: every cross-field and cross-file rule of the
//! profile, reported as named errors. Validation never mutates and
//! never stops at the first problem — it returns the full list, in a
//! deterministic order (card, timeline, shots, scenes, map).

use crate::model::*;
use std::fmt;

/// The kind of a validation failure. Each kind names one rule of the
/// profile; a consumer can match on the kind without parsing text.
#[derive(Debug, Clone, PartialEq)]
pub enum ValidationKind {
    /// Card name is not a valid slug.
    BadSlug,
    /// Card description exceeds its bound.
    DescriptionTooLong,
    /// A probability is outside `[0, 1]` (or `(0, 1]` where noted).
    ProbabilityOutOfRange {
        /// Field path.
        path: String,
    },
    /// A sha256 is present but not 64 lowercase hex characters.
    BadSha256,
    /// A time is negative, non-finite, or a span ends before it starts.
    BadTimeSpan {
        /// Where.
        path: String,
    },
    /// Source duration / fps / dimensions are not positive.
    BadSourceFact {
        /// Field name.
        field: &'static str,
    },
    /// Card shot count disagrees with the timeline or the shot files.
    ShotCountMismatch {
        /// What the card claims.
        card: u32,
        /// What was found.
        found: usize,
    },
    /// Shot indices are not exactly `1..=n` in order.
    ShotIndexSequence {
        /// Position (0-based) of the first wrong index.
        position: usize,
    },
    /// Two shots overlap in time, or a gap appears where the timeline
    /// must be contiguous.
    ShotOverlap {
        /// Index of the later shot.
        shot: u32,
    },
    /// A shot ends after the source duration.
    BeyondDuration {
        /// Shot index.
        shot: u32,
    },
    /// The card's made mix disagrees with the mix computed from the
    /// timeline (per label, beyond tolerance), or a label is missing
    /// on one side.
    MadeMixMismatch {
        /// The label concerned.
        label: Provenance,
    },
    /// Made-mix ratios do not sum to ~1.
    MadeMixSumOutOfRange,
    /// Alternatives are not strictly descending, duplicate the decided
    /// label, or repeat a label.
    AlternativesMalformed {
        /// Shot index.
        shot: u32,
    },
    /// Confidence + alternatives exceeds 1.
    ProbabilityOverflow {
        /// Shot index.
        shot: u32,
    },
    /// The deterministic layer decided a label it may not decide.
    UndecidableLabelDecided {
        /// Shot index.
        shot: u32,
        /// The label.
        label: Provenance,
    },
    /// Timeline and shot file disagree on a shared fact.
    TimelineDetailMismatch {
        /// Shot index.
        shot: u32,
        /// Field name.
        field: &'static str,
    },
    /// A beat, keyframe or transition span lies outside its shot.
    SubShotTimeOutside {
        /// Shot index.
        shot: u32,
    },
    /// A layer region leaves the unit square or has no area.
    RegionOutOfBounds {
        /// Shot index.
        shot: u32,
    },
    /// Scenes do not cover every shot exactly once, in order.
    SceneCoverage,
    /// A map entry names a file the package does not contain, or the
    /// map omits the timeline.
    MapMismatch {
        /// The path concerned.
        path: String,
    },
}

impl fmt::Display for ValidationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidationKind::BadSlug => write!(f, "card name is not a valid slug"),
            ValidationKind::DescriptionTooLong => {
                write!(f, "card description exceeds {MAX_DESCRIPTION_CHARS} chars")
            }
            ValidationKind::ProbabilityOutOfRange { path } => {
                write!(f, "{path}: probability out of range")
            }
            ValidationKind::BadSha256 => write!(f, "source.sha256 is not 64 lowercase hex"),
            ValidationKind::BadTimeSpan { path } => write!(f, "{path}: bad time span"),
            ValidationKind::BadSourceFact { field } => {
                write!(f, "source.{field} is not positive")
            }
            ValidationKind::ShotCountMismatch { card, found } => {
                write!(f, "card claims {card} shots, found {found}")
            }
            ValidationKind::ShotIndexSequence { position } => {
                write!(f, "shot index sequence breaks at position {position}")
            }
            ValidationKind::ShotOverlap { shot } => {
                write!(f, "shot {shot} overlaps or leaves a gap")
            }
            ValidationKind::BeyondDuration { shot } => {
                write!(f, "shot {shot} ends after the source duration")
            }
            ValidationKind::MadeMixMismatch { label } => {
                write!(f, "made mix disagrees with the timeline for {label}")
            }
            ValidationKind::MadeMixSumOutOfRange => {
                write!(f, "made mix ratios do not sum to ~1")
            }
            ValidationKind::AlternativesMalformed { shot } => {
                write!(f, "shot {shot}: alternatives malformed")
            }
            ValidationKind::ProbabilityOverflow { shot } => {
                write!(f, "shot {shot}: confidence + alternatives exceeds 1")
            }
            ValidationKind::UndecidableLabelDecided { shot, label } => write!(
                f,
                "shot {shot}: the tools decided {label}, which needs an image reader"
            ),
            ValidationKind::TimelineDetailMismatch { shot, field } => {
                write!(f, "shot {shot}: timeline and shot file disagree on {field}")
            }
            ValidationKind::SubShotTimeOutside { shot } => {
                write!(
                    f,
                    "shot {shot}: a beat/keyframe/transition lies outside the shot"
                )
            }
            ValidationKind::RegionOutOfBounds { shot } => {
                write!(f, "shot {shot}: a layer region leaves the unit square")
            }
            ValidationKind::SceneCoverage => {
                write!(f, "scenes do not cover every shot exactly once, in order")
            }
            ValidationKind::MapMismatch { path } => {
                write!(f, "map entry {path} does not match the package contents")
            }
        }
    }
}

/// One validation failure.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidationError {
    /// The rule that failed.
    pub kind: ValidationKind,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "validate: {}", self.kind)
    }
}

impl std::error::Error for ValidationError {}

fn push(errs: &mut Vec<ValidationError>, kind: ValidationKind) {
    errs.push(ValidationError { kind });
}

fn prob_ok(v: f64) -> bool {
    v.is_finite() && (0.0..=1.0).contains(&v)
}

/// Validate one classification on its own (probability arithmetic and
/// the deterministic-decision rule). `shot` is the owning shot index.
pub fn validate_classification(c: &Classification, shot: u32, errs: &mut Vec<ValidationError>) {
    if !prob_ok(c.confidence) || c.confidence <= 0.0 {
        push(
            errs,
            ValidationKind::ProbabilityOutOfRange {
                path: format!("shot {shot} inferred.p"),
            },
        );
    }
    let mut sum = c.confidence;
    let mut prev = f64::INFINITY;
    let mut malformed = false;
    for (label, p) in &c.alternatives {
        if !prob_ok(*p) || *p <= 0.0 {
            push(
                errs,
                ValidationKind::ProbabilityOutOfRange {
                    path: format!("shot {shot} inferred.alternatives"),
                },
            );
        }
        if *p >= prev || *label == c.label {
            malformed = true;
        }
        if c.alternatives.iter().filter(|(l, _)| l == label).count() > 1 {
            malformed = true;
        }
        prev = *p;
        sum += *p;
    }
    if malformed {
        push(errs, ValidationKind::AlternativesMalformed { shot });
    }
    if sum > 1.0 + PROB_EPS {
        push(errs, ValidationKind::ProbabilityOverflow { shot });
    }
    if c.decided_by == DecidedBy::Tools && !c.label.deterministic_decidable() {
        push(
            errs,
            ValidationKind::UndecidableLabelDecided {
                shot,
                label: c.label,
            },
        );
    }
}

/// Validate a whole package. `present_paths` is the set of
/// package-relative paths that exist on disk (used for the map check);
/// pass the paths [`crate::read_package`] found, or an empty slice to
/// skip the map existence check.
pub fn validate_package(pkg: &Package, present_paths: &[String]) -> Vec<ValidationError> {
    let mut errs = Vec::new();
    let card = &pkg.card;

    // ---- card ----
    if !is_valid_slug(&card.name) {
        push(&mut errs, ValidationKind::BadSlug);
    }
    if card.description.chars().count() > MAX_DESCRIPTION_CHARS {
        push(&mut errs, ValidationKind::DescriptionTooLong);
    }
    if let Some(h) = &card.source.sha256
        && (h.len() != 64
            || !h
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()))
    {
        push(&mut errs, ValidationKind::BadSha256);
    }
    if card.source.duration_s <= 0.0 || !card.source.duration_s.is_finite() {
        push(
            &mut errs,
            ValidationKind::BadSourceFact { field: "duration" },
        );
    }
    if card.source.fps <= 0.0 || !card.source.fps.is_finite() {
        push(&mut errs, ValidationKind::BadSourceFact { field: "fps" });
    }
    if card.source.width == 0 || card.source.height == 0 {
        push(&mut errs, ValidationKind::BadSourceFact { field: "size" });
    }
    if !prob_ok(card.confidence) {
        push(
            &mut errs,
            ValidationKind::ProbabilityOutOfRange {
                path: "confidence".to_string(),
            },
        );
    }
    let mix_sum: f64 = card.made_mix.iter().map(|e| e.ratio).sum();
    for e in &card.made_mix {
        if !prob_ok(e.ratio) {
            push(
                &mut errs,
                ValidationKind::ProbabilityOutOfRange {
                    path: format!("made_mix.{}", e.label.id()),
                },
            );
        }
    }
    if (mix_sum - 1.0).abs() > PROB_EPS && !card.made_mix.is_empty() {
        push(&mut errs, ValidationKind::MadeMixSumOutOfRange);
    }
    if card.shots as usize != pkg.timeline.len() {
        push(
            &mut errs,
            ValidationKind::ShotCountMismatch {
                card: card.shots,
                found: pkg.timeline.len(),
            },
        );
    }
    if card.shots as usize != pkg.shots.len() {
        push(
            &mut errs,
            ValidationKind::ShotCountMismatch {
                card: card.shots,
                found: pkg.shots.len(),
            },
        );
    }

    // ---- made mix vs timeline ----
    let computed = pkg.computed_made_mix();
    for label in Provenance::ALL {
        let card_ratio = card
            .made_mix
            .iter()
            .find(|e| e.label == label)
            .map(|e| e.ratio);
        let computed_ratio = computed.iter().find(|e| e.label == label).map(|e| e.ratio);
        let mismatch = match (card_ratio, computed_ratio) {
            (None, None) => false,
            (Some(a), Some(b)) => (a - b).abs() > PROB_EPS,
            _ => true,
        };
        if mismatch {
            push(&mut errs, ValidationKind::MadeMixMismatch { label });
        }
    }

    // ---- timeline ----
    for (i, s) in pkg.timeline.iter().enumerate() {
        if s.index as usize != i + 1 {
            push(&mut errs, ValidationKind::ShotIndexSequence { position: i });
            break;
        }
    }
    let mut prev_end: Option<f64> = None;
    for s in &pkg.timeline {
        if !s.start_s.is_finite() || !s.end_s.is_finite() || s.start_s < 0.0 || s.end_s <= s.start_s
        {
            push(
                &mut errs,
                ValidationKind::BadTimeSpan {
                    path: format!("timeline shot {}", s.index),
                },
            );
        }
        if let Some(pe) = prev_end
            && (s.start_s - pe).abs() > 0.05
        {
            push(&mut errs, ValidationKind::ShotOverlap { shot: s.index });
        }
        if s.end_s > card.source.duration_s + 0.05 {
            push(&mut errs, ValidationKind::BeyondDuration { shot: s.index });
        }
        prev_end = Some(s.end_s);
        // timeline percent arithmetic
        if s.made.confidence_pct == 0 || s.made.confidence_pct > 100 {
            push(
                &mut errs,
                ValidationKind::ProbabilityOutOfRange {
                    path: format!("timeline shot {} made~", s.index),
                },
            );
        }
        if let Some((_, pct)) = &s.made.runner_up
            && (*pct == 0 || *pct >= s.made.confidence_pct)
        {
            push(
                &mut errs,
                ValidationKind::ProbabilityOutOfRange {
                    path: format!("timeline shot {} made~ runner-up", s.index),
                },
            );
        }
    }

    // ---- shot files + cross-checks ----
    for (i, d) in pkg.shots.iter().enumerate() {
        if d.index as usize != i + 1 {
            push(&mut errs, ValidationKind::ShotIndexSequence { position: i });
            break;
        }
    }
    for d in &pkg.shots {
        validate_classification(&d.inferred, d.index, &mut errs);
        if !d.start_s.is_finite() || !d.end_s.is_finite() || d.start_s < 0.0 || d.end_s <= d.start_s
        {
            push(
                &mut errs,
                ValidationKind::BadTimeSpan {
                    path: format!("shot {}", d.index),
                },
            );
        }
        for b in &d.beats {
            if b.at_s < d.start_s - PROB_EPS || b.at_s > d.end_s + PROB_EPS {
                push(
                    &mut errs,
                    ValidationKind::SubShotTimeOutside { shot: d.index },
                );
            }
        }
        for (t, _) in &d.keyframes {
            if *t < d.start_s - PROB_EPS || *t > d.end_s + PROB_EPS {
                push(
                    &mut errs,
                    ValidationKind::SubShotTimeOutside { shot: d.index },
                );
            }
        }
        if let Some(t) = &d.transition_in
            && let Some((a, b)) = t.span
            && (a < d.start_s - 1.0 || b > d.end_s + PROB_EPS || b < a)
        {
            push(
                &mut errs,
                ValidationKind::SubShotTimeOutside { shot: d.index },
            );
        }
        for l in &d.layers {
            let [x, y, w, h] = l.region;
            let ok = [x, y, w, h].iter().all(|v| v.is_finite())
                && x >= 0.0
                && y >= 0.0
                && w > 0.0
                && h > 0.0
                && x + w <= 1.0 + PROB_EPS
                && y + h <= 1.0 + PROB_EPS;
            if !ok {
                push(
                    &mut errs,
                    ValidationKind::RegionOutOfBounds { shot: d.index },
                );
            }
        }
        // cross-check against the timeline line for the same shot
        if let Some(t) = pkg.timeline.iter().find(|t| t.index == d.index) {
            let mismatch = |field: &'static str, errs: &mut Vec<ValidationError>| {
                push(
                    errs,
                    ValidationKind::TimelineDetailMismatch {
                        shot: d.index,
                        field,
                    },
                );
            };
            if (t.start_s - d.start_s).abs() > 0.05 || (t.end_s - d.end_s).abs() > 0.05 {
                mismatch("time", &mut errs);
            }
            if t.camera != d.camera {
                mismatch("camera", &mut errs);
            }
            if t.overlays != d.overlays {
                mismatch("overlays", &mut errs);
            }
            if t.made.label != d.inferred.label {
                mismatch("made", &mut errs);
            }
            let pct = (d.inferred.confidence * 100.0).round() as i64;
            if (t.made.confidence_pct as i64 - pct).abs() > 1 {
                mismatch("made_pct", &mut errs);
            }
            let tl_flags = |f: TimelineFlag| t.flags.contains(&f);
            if tl_flags(TimelineFlag::ToConfirm) != d.inferred.uncertain {
                mismatch("flag_to_confirm", &mut errs);
            }
            if tl_flags(TimelineFlag::Disputed) != d.inferred.disputed {
                mismatch("flag_disputed", &mut errs);
            }
            if tl_flags(TimelineFlag::LowConfidence) != d.inferred.low_confidence() {
                mismatch("flag_low_confidence", &mut errs);
            }
            if tl_flags(TimelineFlag::UserCorrection) != (d.inferred.decided_by == DecidedBy::Human)
            {
                mismatch("flag_user_correction", &mut errs);
            }
            match (&t.transition, &d.transition_in) {
                (None, None) => {}
                (Some(tm), Some(ti)) => {
                    if tm.kind != ti.kind {
                        mismatch("transition", &mut errs);
                    }
                }
                _ => mismatch("transition", &mut errs),
            }
        }
    }

    // ---- scenes ----
    if !pkg.scenes.is_empty() {
        let mut covered: Vec<u32> = Vec::new();
        for s in &pkg.scenes {
            if s.first_shot > s.last_shot {
                push(&mut errs, ValidationKind::SceneCoverage);
                break;
            }
            covered.extend(s.first_shot..=s.last_shot);
        }
        let expected: Vec<u32> = (1..=pkg.timeline.len() as u32).collect();
        if covered != expected {
            push(&mut errs, ValidationKind::SceneCoverage);
        }
        if let Some(n) = card.scenes
            && n as usize != pkg.scenes.len()
        {
            push(&mut errs, ValidationKind::SceneCoverage);
        }
        for d in &pkg.shots {
            if let Some(sn) = d.scene {
                let ok = pkg
                    .scenes
                    .iter()
                    .any(|s| s.n == sn && s.first_shot <= d.index && d.index <= s.last_shot);
                if !ok {
                    push(&mut errs, ValidationKind::SceneCoverage);
                }
            }
        }
    }

    // ---- map ----
    if !pkg.map.is_empty() {
        let has_timeline = pkg.map.iter().any(|e| e.path == "video/timeline.md");
        if !has_timeline {
            push(
                &mut errs,
                ValidationKind::MapMismatch {
                    path: "video/timeline.md".to_string(),
                },
            );
        }
        if !present_paths.is_empty() {
            for e in &pkg.map {
                let p = &e.path;
                if p.ends_with('/') || p.contains('*') {
                    continue;
                }
                if !present_paths.iter().any(|x| x == p) {
                    push(&mut errs, ValidationKind::MapMismatch { path: p.clone() });
                }
            }
        }
    }

    errs
}
