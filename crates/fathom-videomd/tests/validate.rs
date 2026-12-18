//! Adversarial validation gates: mixed provenance is checked per
//! shot (never per file), and each broken rule is refused by name.

use fathom_videomd::*;

fn shot_detail(index: u32, start: f64, end: f64, c: Classification) -> ShotDetail {
    ShotDetail {
        index,
        start_s: start,
        end_s: end,
        camera: "static".to_string(),
        overlays: vec![],
        inferred: c,
        real_material: false,
        ai_edits: vec![],
        scene: None,
        beats: vec![],
        layers: vec![],
        transition_in: None,
        keyframes: vec![],
        frames: Frames::default(),
        verdict: "v".to_string(),
        body: "b".to_string(),
        tokens: 1,
    }
}

fn timeline_shot(index: u32, start: f64, end: f64, label: Provenance, pct: u8) -> TimelineShot {
    TimelineShot {
        index,
        start_s: start,
        end_s: end,
        story: None,
        seen: None,
        act: None,
        camera: "static".to_string(),
        transition: None,
        overlays: vec![],
        made: MadeSummary {
            label,
            confidence_pct: pct,
            runner_up: None,
        },
        material: None,
        remake: None,
        flags: vec![],
    }
}

fn cls(label: Provenance, confidence: f64, alternatives: Vec<(Provenance, f64)>) -> Classification {
    Classification {
        label,
        confidence,
        alternatives,
        decided_by: DecidedBy::Tools,
        uncertain: false,
        disputed: false,
    }
}

/// Two shots, two provenances, 50/50 by duration: a clean mixed file.
fn mixed_package() -> Package {
    let live = cls(Provenance::LiveAction, 0.9, vec![]);
    let gen_cls = cls(Provenance::AiVideo, 0.7, vec![]);
    Package {
        card: Card {
            name: "mixed".to_string(),
            description: "half filmed, half generated".to_string(),
            source: SourceInfo {
                file: "m.mp4".to_string(),
                sha256: None,
                duration_s: 20.0,
                width: 1280,
                height: 720,
                fps: 25.0,
                aspect: "16:9".to_string(),
            },
            shots: 2,
            scenes: None,
            transcript: None,
            lang: "en".to_string(),
            made_mix: vec![
                MixEntry {
                    label: Provenance::LiveAction,
                    ratio: 0.5,
                },
                MixEntry {
                    label: Provenance::AiVideo,
                    ratio: 0.5,
                },
            ],
            confidence: 0.8,
            readers: vec![DecidedBy::Tools],
            open_questions: 0,
            generator: Generator {
                name: "test".to_string(),
                version: "1".to_string(),
            },
        },
        body: String::new(),
        map: vec![],
        timeline: vec![
            timeline_shot(1, 0.0, 10.0, Provenance::LiveAction, 90),
            timeline_shot(2, 10.0, 20.0, Provenance::AiVideo, 70),
        ],
        timeline_tokens: 10,
        scenes: vec![],
        scenes_tokens: 0,
        shots: vec![
            shot_detail(1, 0.0, 10.0, live),
            shot_detail(2, 10.0, 20.0, gen_cls),
        ],
    }
}

fn kinds(errs: &[ValidationError]) -> Vec<ValidationKind> {
    errs.iter().map(|e| e.kind.clone()).collect()
}

#[test]
fn mixed_provenance_validates_per_shot() {
    let pkg = mixed_package();
    let errs = validate::validate_package(&pkg, &[]);
    assert!(
        errs.is_empty(),
        "clean mixed package must validate: {errs:?}"
    );
    // The classes are per-shot facts, not a file-level label.
    assert_eq!(pkg.timeline[0].made.label.class(), ProvenanceClass::Filmed);
    assert_eq!(
        pkg.timeline[1].made.label.class(),
        ProvenanceClass::Generated
    );
}

#[test]
fn lying_made_mix_is_refused_by_name() {
    let mut pkg = mixed_package();
    pkg.card.made_mix = vec![
        MixEntry {
            label: Provenance::LiveAction,
            ratio: 0.9,
        },
        MixEntry {
            label: Provenance::AiVideo,
            ratio: 0.1,
        },
    ];
    let errs = validate::validate_package(&pkg, &[]);
    let ks = kinds(&errs);
    assert!(ks.contains(&ValidationKind::MadeMixMismatch {
        label: Provenance::LiveAction
    }));
    assert!(ks.contains(&ValidationKind::MadeMixMismatch {
        label: Provenance::AiVideo
    }));
}

#[test]
fn probability_overflow_is_refused() {
    let mut pkg = mixed_package();
    pkg.shots[0].inferred = cls(
        Provenance::LiveAction,
        0.62,
        vec![(Provenance::AiVideo, 0.5)],
    );
    pkg.timeline[0].made.confidence_pct = 62;
    let errs = validate::validate_package(&pkg, &[]);
    assert!(kinds(&errs).contains(&ValidationKind::ProbabilityOverflow { shot: 1 }));
}

#[test]
fn unsorted_alternatives_are_refused() {
    let mut pkg = mixed_package();
    pkg.shots[0].inferred = cls(
        Provenance::LiveAction,
        0.5,
        vec![(Provenance::AiVideo, 0.05), (Provenance::Cg3d, 0.3)],
    );
    pkg.timeline[0].made.confidence_pct = 50;
    pkg.timeline[0].flags = vec![TimelineFlag::LowConfidence];
    let errs = validate::validate_package(&pkg, &[]);
    assert!(kinds(&errs).contains(&ValidationKind::AlternativesMalformed { shot: 1 }));
}

#[test]
fn tools_may_not_decide_undecidable_labels() {
    let mut pkg = mixed_package();
    pkg.shots[1].inferred = cls(Provenance::Anim2d, 0.7, vec![]);
    pkg.timeline[1].made.label = Provenance::Anim2d;
    // Keep the mix consistent so only the decidability rule can fire.
    pkg.card.made_mix = vec![
        MixEntry {
            label: Provenance::LiveAction,
            ratio: 0.5,
        },
        MixEntry {
            label: Provenance::Anim2d,
            ratio: 0.5,
        },
    ];
    let errs = validate::validate_package(&pkg, &[]);
    assert!(
        kinds(&errs).contains(&ValidationKind::UndecidableLabelDecided {
            shot: 2,
            label: Provenance::Anim2d
        })
    );
}

#[test]
fn overlapping_shots_are_refused() {
    let mut pkg = mixed_package();
    pkg.timeline[1].start_s = 9.0;
    pkg.shots[1].start_s = 9.0;
    let errs = validate::validate_package(&pkg, &[]);
    assert!(kinds(&errs).contains(&ValidationKind::ShotOverlap { shot: 2 }));
}

#[test]
fn unknown_timeline_label_is_a_named_parse_error() {
    let text = "---\nvideomd: 1\npart: timeline\nshots: 1\ntokens: 5\n---\n\n# Timeline\n\n```videomd-timeline\n#01 0.0-5.0 | camera static | made~ hologram 90%\n```\n";
    let err = parse::parse_timeline(text).expect_err("must refuse");
    assert!(matches!(err, ParseError::BadLine { .. }));
}

#[test]
fn unknown_card_key_is_a_named_parse_error() {
    let text = "---\nvideomd: 1\nname: x\ndescription: d\nsource:\n  file: f.mp4\n  duration: 5.0\n  size: 640x480\n  fps: 30.0\n  aspect: \"4:3\"\nshots: 1\nlang: en\nmade_mix:\n  live_action: 1.0\nconfidence: 0.5\nreaders:\n  - tools\nopen_questions: 0\ngenerator:\n  name: t\n  version: \"1\"\nbogus: true\n---\n\nbody\n";
    let err = parse::parse_card(text).expect_err("must refuse");
    assert!(matches!(err, ParseError::UnknownField { .. }));
}
