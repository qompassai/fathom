//! The deterministic provenance classifier: measured signals in, a
//! per-shot classification out.
//!
//! The rule table follows the discipline of the upstream tool:
//! deterministic evidence is decisive for *temporal* questions (is
//! anything moving? is the frame a rigid pan/zoom of one still? are
//! pixels exactly frozen?) and for flat, captured content; it is weak
//! for filmed-vs-generated-vs-rendered texture, where it answers with
//! modest confidence and a named runner-up. Three labels carry no
//! pixel test at all — drawn animation, stop-motion, and cut-in film
//! footage — and are returned only as undecided candidates for an
//! image reader (model, agent or human) to settle. The classifier is
//! a pure function: same signals, same answer, no state.

use crate::model::{Classification, DecidedBy, Provenance};

/// Measured signals for one shot. Every score is in `[0, 1]`; producers
/// (frame samplers, texture probes) own the measurements — this module
/// owns only the decision table.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ShotSignals {
    /// Shot duration in seconds.
    pub duration_s: f64,
    /// Mean absolute per-pixel difference between consecutive sampled
    /// frames, normalised to `[0, 1]`.
    pub mean_abs_diff: f64,
    /// Share of consecutive frame pairs that are (near-)identical.
    pub frozen_fraction: f64,
    /// Residual of the best rigid pan/zoom fit of a single still image
    /// (`Some(0)` = the shot is exactly one still, moved). `None` when
    /// the fit was not computed.
    pub rigid_still_fit: Option<f64>,
    /// Photographic texture evidence.
    pub photo_texture: f64,
    /// Rendered (CG) texture evidence.
    pub render_texture: f64,
    /// Drawn / cel texture evidence.
    pub drawn_texture: f64,
    /// Screen content (UI, window chrome, text rendering) detected.
    pub screen_content: bool,
    /// Share of frame area covered by flat text/card regions.
    pub card_fraction: f64,
    /// Temporal-artifact evidence characteristic of generated video.
    pub temporal_artifacts: f64,
    /// A talking head is present.
    pub talking_head: bool,
    /// Lip motion is driven by the audio track (avatar signature).
    pub lip_driven: bool,
    /// Source frame rate, when known.
    pub source_fps: Option<f64>,
}

impl Default for ShotSignals {
    fn default() -> Self {
        ShotSignals {
            duration_s: 0.0,
            mean_abs_diff: 0.0,
            frozen_fraction: 0.0,
            rigid_still_fit: None,
            photo_texture: 0.0,
            render_texture: 0.0,
            drawn_texture: 0.0,
            screen_content: false,
            card_fraction: 0.0,
            temporal_artifacts: 0.0,
            talking_head: false,
            lip_driven: false,
            source_fps: None,
        }
    }
}

/// The outcome of classifying one shot.
#[derive(Debug, Clone, PartialEq)]
pub enum ClassificationOutcome {
    /// A decided classification (`decided_by` is always `Tools`).
    Decided(Classification),
    /// The deterministic layer cannot decide; an image reader must.
    Undecided {
        /// Candidate labels, most likely first. Always contains at
        /// least one label that is not deterministically decidable, or
        /// documents a texture ambiguity between decidable labels.
        candidates: Vec<Provenance>,
        /// Why the layer cannot decide, in one line.
        reason: &'static str,
    },
}

fn decided(
    label: Provenance,
    confidence: f64,
    runner_up: Option<(Provenance, f64)>,
) -> ClassificationOutcome {
    ClassificationOutcome::Decided(Classification {
        label,
        confidence,
        alternatives: runner_up.into_iter().collect(),
        decided_by: DecidedBy::Tools,
        uncertain: false,
        disputed: false,
    })
}

/// Classify one shot from its measured signals.
///
/// Rules fire in order; the first match wins. Thresholds are the
/// profile's decision table (see `FORMAT.md`): temporal facts first,
/// then captured/flat content, then texture.
pub fn classify_shot(s: &ShotSignals) -> ClassificationOutcome {
    // 1. Exactly frozen pixels: a held frame.
    if s.frozen_fraction >= 0.98 && s.mean_abs_diff <= 0.002 {
        return decided(
            Provenance::StaticHold,
            0.97,
            Some((Provenance::StillMotion, 0.02)),
        );
    }
    // 2. Screen content is decisive when detected.
    if s.screen_content {
        return decided(
            Provenance::ScreenCapture,
            0.90,
            Some((Provenance::CodeRender, 0.05)),
        );
    }
    // 3. A rigid pan/zoom of one still (with some motion present).
    if let Some(residual) = s.rigid_still_fit
        && residual <= 0.02
        && s.mean_abs_diff > 0.002
    {
        return decided(
            Provenance::StillMotion,
            0.93,
            Some((Provenance::StaticHold, 0.04)),
        );
    }
    // 4. Mostly flat text/card area with rendered texture: code/template.
    if s.card_fraction >= 0.6 && s.render_texture >= 0.5 {
        return decided(
            Provenance::CodeRender,
            0.88,
            Some((Provenance::ScreenCapture, 0.05)),
        );
    }
    // 5. A talking head whose lips are driven by the audio: an avatar.
    if s.talking_head && s.lip_driven {
        return decided(
            Provenance::Avatar,
            0.85,
            Some((Provenance::LiveAction, 0.10)),
        );
    }
    // 6. Strong drawn texture: drawn animation vs a render is a visual
    //    call (and physical puppets photograph the same way). Never
    //    decided here.
    if s.drawn_texture >= 0.7 {
        let mut candidates = vec![Provenance::Anim2d, Provenance::Cg3d];
        if s.frozen_fraction >= 0.3 {
            candidates.insert(1, Provenance::StopMotion);
        }
        return ClassificationOutcome::Undecided {
            candidates,
            reason: "drawn or puppet frames carry no pixel test; an image reader must decide",
        };
    }
    // 7. Clearly rendered texture.
    if s.render_texture >= 0.75 && s.render_texture > s.photo_texture + 0.1 {
        return decided(Provenance::Cg3d, 0.80, Some((Provenance::AiVideo, 0.12)));
    }
    // 8. Photographic texture.
    if s.photo_texture >= 0.7 {
        // 24/25 fps camera footage: pixels cannot tell footage shot
        // for this video from cut-in film footage.
        if let Some(fps) = s.source_fps
            && ((fps - 24.0).abs() <= 0.5 || (fps - 25.0).abs() <= 0.5)
        {
            return ClassificationOutcome::Undecided {
                candidates: vec![Provenance::LiveAction, Provenance::FilmFootage],
                reason: "camera footage at 24/25 fps: pixels cannot distinguish filmed-here from film footage",
            };
        }
        if s.temporal_artifacts >= 0.6 {
            return decided(
                Provenance::AiVideo,
                0.62,
                Some((Provenance::LiveAction, 0.30)),
            );
        }
        return decided(
            Provenance::LiveAction,
            0.85,
            Some((Provenance::AiVideo, 0.10)),
        );
    }
    // 9. Weaker photographic evidence with strong temporal artifacts.
    if s.temporal_artifacts >= 0.7 && s.photo_texture >= 0.4 {
        return decided(
            Provenance::AiVideo,
            0.66,
            Some((Provenance::LiveAction, 0.25)),
        );
    }
    // 10. Nothing decisive: name the plausible set for an image reader.
    ClassificationOutcome::Undecided {
        candidates: vec![
            Provenance::LiveAction,
            Provenance::AiVideo,
            Provenance::Cg3d,
        ],
        reason: "no signal is decisive for this shot",
    }
}
