//! Classification gates: one fixture per provenance class, the
//! undecidable classes returning named candidates (never a silent
//! misclassification), and every decided outcome passing the
//! classification validator.

use fathom_videomd::classify::{ClassificationOutcome, ShotSignals, classify_shot};
use fathom_videomd::*;

fn decided_label(s: &ShotSignals) -> Classification {
    match classify_shot(s) {
        ClassificationOutcome::Decided(c) => {
            assert_eq!(c.decided_by, DecidedBy::Tools);
            let mut errs = Vec::new();
            validate::validate_classification(&c, 1, &mut errs);
            assert!(
                errs.is_empty(),
                "decided classification must validate: {errs:?}"
            );
            c
        }
        ClassificationOutcome::Undecided { candidates, reason } => {
            panic!("expected a decision, got undecided {candidates:?} ({reason})")
        }
    }
}

fn base() -> ShotSignals {
    ShotSignals {
        duration_s: 4.0,
        ..Default::default()
    }
}

#[test]
fn static_hold_from_frozen_pixels() {
    let mut s = base();
    s.frozen_fraction = 0.995;
    s.mean_abs_diff = 0.0005;
    assert_eq!(decided_label(&s).label, Provenance::StaticHold);
}

#[test]
fn screen_capture_from_screen_content() {
    let mut s = base();
    s.screen_content = true;
    s.mean_abs_diff = 0.05;
    assert_eq!(decided_label(&s).label, Provenance::ScreenCapture);
}

#[test]
fn still_motion_from_rigid_fit() {
    let mut s = base();
    s.rigid_still_fit = Some(0.008);
    s.mean_abs_diff = 0.04;
    s.frozen_fraction = 0.2;
    assert_eq!(decided_label(&s).label, Provenance::StillMotion);
}

#[test]
fn code_render_from_card_area() {
    let mut s = base();
    s.card_fraction = 0.8;
    s.render_texture = 0.7;
    s.mean_abs_diff = 0.1;
    assert_eq!(decided_label(&s).label, Provenance::CodeRender);
}

#[test]
fn avatar_from_driven_lips() {
    let mut s = base();
    s.talking_head = true;
    s.lip_driven = true;
    s.photo_texture = 0.8;
    assert_eq!(decided_label(&s).label, Provenance::Avatar);
}

#[test]
fn cg3d_from_render_texture() {
    let mut s = base();
    s.render_texture = 0.9;
    s.photo_texture = 0.2;
    s.mean_abs_diff = 0.2;
    assert_eq!(decided_label(&s).label, Provenance::Cg3d);
}

#[test]
fn live_action_from_photo_texture() {
    let mut s = base();
    s.photo_texture = 0.9;
    s.temporal_artifacts = 0.1;
    s.source_fps = Some(30.0);
    s.mean_abs_diff = 0.15;
    assert_eq!(decided_label(&s).label, Provenance::LiveAction);
}

#[test]
fn ai_video_from_temporal_artifacts() {
    let mut s = base();
    s.photo_texture = 0.8;
    s.temporal_artifacts = 0.75;
    s.source_fps = Some(30.0);
    assert_eq!(decided_label(&s).label, Provenance::AiVideo);
}

#[test]
fn drawn_frames_are_undecided_with_named_candidates() {
    let mut s = base();
    s.drawn_texture = 0.85;
    s.mean_abs_diff = 0.1;
    match classify_shot(&s) {
        ClassificationOutcome::Undecided { candidates, .. } => {
            assert!(candidates.contains(&Provenance::Anim2d));
            assert!(candidates.contains(&Provenance::Cg3d));
        }
        other => panic!("expected undecided, got {other:?}"),
    }
    // Held drawn frames add stop-motion to the candidate set.
    s.frozen_fraction = 0.45;
    match classify_shot(&s) {
        ClassificationOutcome::Undecided { candidates, .. } => {
            assert!(candidates.contains(&Provenance::StopMotion));
        }
        other => panic!("expected undecided, got {other:?}"),
    }
}

#[test]
fn film_fps_photo_footage_is_undecided() {
    let mut s = base();
    s.photo_texture = 0.92;
    s.source_fps = Some(24.0);
    s.mean_abs_diff = 0.12;
    match classify_shot(&s) {
        ClassificationOutcome::Undecided { candidates, .. } => {
            assert_eq!(
                candidates,
                vec![Provenance::LiveAction, Provenance::FilmFootage]
            );
        }
        other => panic!("expected undecided, got {other:?}"),
    }
}

#[test]
fn empty_signals_are_undecided_not_guessed() {
    let s = base();
    match classify_shot(&s) {
        ClassificationOutcome::Undecided { candidates, .. } => {
            assert_eq!(candidates.len(), 3);
        }
        other => panic!("expected undecided, got {other:?}"),
    }
}
