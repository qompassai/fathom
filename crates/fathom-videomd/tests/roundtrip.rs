//! Round-trip gates: a mixed-provenance package (filmed / generated /
//! coded, with an AI edit over the filmed shot and a composite layer
//! in the generated one) is written, read back, written again — the
//! second write must be byte-identical to the first, and the package
//! must validate clean.

use fathom_videomd::*;
use std::fs;
use std::path::{Path, PathBuf};

fn cls(
    label: Provenance,
    confidence: f64,
    alt: Option<(Provenance, f64)>,
    uncertain: bool,
) -> Classification {
    Classification {
        label,
        confidence,
        alternatives: alt.into_iter().collect(),
        decided_by: DecidedBy::Tools,
        uncertain,
        disputed: false,
    }
}

fn fixture_package() -> Package {
    let card = Card {
        name: "sample-ref".to_string(),
        description:
            "A presenter opens a box, a generated product spin, then a code-rendered spec card. Made with (inferred): live action, AI video, code render."
                .to_string(),
        source: SourceInfo {
            file: "ref.mp4".to_string(),
            sha256: Some(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            ),
            duration_s: 30.0,
            width: 1920,
            height: 1080,
            fps: 30.0,
            aspect: "16:9".to_string(),
        },
        shots: 3,
        scenes: Some(1),
        transcript: None,
        lang: "en".to_string(),
        made_mix: vec![
            MixEntry {
                label: Provenance::LiveAction,
                ratio: 0.4,
            },
            MixEntry {
                label: Provenance::AiVideo,
                ratio: 0.3,
            },
            MixEntry {
                label: Provenance::CodeRender,
                ratio: 0.3,
            },
        ],
        confidence: 0.82,
        readers: vec![DecidedBy::Tools, DecidedBy::Model],
        open_questions: 1,
        generator: Generator {
            name: "fathom-videomd".to_string(),
            version: "0.2.0".to_string(),
        },
    };
    let body = "# ref.mp4\n\n**Verdict** (inferred): a three-part product short.\n\n## Map\n\n```videomd-map\nvideo/timeline.md | 210 | Timeline: one line per shot · what a stretch says\nvideo/scenes.md | 40 | Scenes: the parts of a long video · read first for a long video\nvideo/shots/*.md | - | Per-shot detail · checking one shot\n```\n"
        .to_string();
    let map = vec![
        MapEntry {
            path: "video/timeline.md".to_string(),
            tokens: Some(210),
            title: "Timeline: one line per shot".to_string(),
            when: "what a stretch says".to_string(),
        },
        MapEntry {
            path: "video/scenes.md".to_string(),
            tokens: Some(40),
            title: "Scenes: the parts of a long video".to_string(),
            when: "read first for a long video".to_string(),
        },
        MapEntry {
            path: "video/shots/*.md".to_string(),
            tokens: None,
            title: "Per-shot detail".to_string(),
            when: "checking one shot".to_string(),
        },
    ];
    let timeline = vec![
        TimelineShot {
            index: 1,
            start_s: 0.0,
            end_s: 12.0,
            story: Some("hook, the promise".to_string()),
            seen: Some("hands open a matte-black box".to_string()),
            act: Some("calm, deliberate".to_string()),
            camera: "push_in".to_string(),
            transition: None,
            overlays: vec!["subtitle".to_string()],
            made: MadeSummary {
                label: Provenance::LiveAction,
                confidence_pct: 85,
                runner_up: Some((Provenance::AiVideo, 10)),
            },
            material: Some("photo".to_string()),
            remake: Some("reshoot".to_string()),
            flags: vec![],
        },
        TimelineShot {
            index: 2,
            start_s: 12.0,
            end_s: 21.0,
            story: Some("the product, turning".to_string()),
            seen: Some("the box rotates on a seamless backdrop".to_string()),
            act: None,
            camera: "orbit".to_string(),
            transition: Some(TransitionMark {
                kind: TransitionKind::Dissolve,
                duration_s: Some(0.4),
            }),
            overlays: vec![],
            made: MadeSummary {
                label: Provenance::AiVideo,
                confidence_pct: 62,
                runner_up: Some((Provenance::LiveAction, 30)),
            },
            material: Some("ai_image".to_string()),
            remake: Some("generate".to_string()),
            flags: vec![TimelineFlag::ToConfirm],
        },
        TimelineShot {
            index: 3,
            start_s: 21.0,
            end_s: 30.0,
            story: Some("the spec, on a card".to_string()),
            seen: Some("a spec card builds line by line".to_string()),
            act: None,
            camera: "static".to_string(),
            transition: Some(TransitionMark {
                kind: TransitionKind::JumpCut,
                duration_s: None,
            }),
            overlays: vec!["styled_text".to_string()],
            made: MadeSummary {
                label: Provenance::CodeRender,
                confidence_pct: 88,
                runner_up: Some((Provenance::ScreenCapture, 5)),
            },
            material: None,
            remake: Some("rebuild in code".to_string()),
            flags: vec![],
        },
    ];
    let shots = vec![
        ShotDetail {
            index: 1,
            start_s: 0.0,
            end_s: 12.0,
            camera: "push_in".to_string(),
            overlays: vec!["subtitle".to_string()],
            inferred: cls(Provenance::LiveAction, 0.85, Some((Provenance::AiVideo, 0.10)), false),
            real_material: false,
            ai_edits: vec![AiEdit::FaceSwap],
            scene: Some(1),
            beats: vec![Beat {
                at_s: 3.25,
                what: "the lid starts to move".to_string(),
            }],
            layers: vec![],
            transition_in: None,
            keyframes: vec![
                (0.0, KeyframeRole::First),
                (5.5, KeyframeRole::MoveStart),
                (11.9, KeyframeRole::Last),
            ],
            frames: Frames {
                sheet: Some("shots/01.jpg".to_string()),
                first: Some("shots/01_first.jpg".to_string()),
                last: None,
            },
            verdict: "the promise".to_string(),
            body: "Seen: hands open a matte-black box on a table.\n\nInference: skin texture and sensor noise are photographic; the face is swapped (edge artefacts at the jaw)."
                .to_string(),
            tokens: 96,
        },
        ShotDetail {
            index: 2,
            start_s: 12.0,
            end_s: 21.0,
            camera: "orbit".to_string(),
            overlays: vec![],
            inferred: cls(Provenance::AiVideo, 0.62, Some((Provenance::LiveAction, 0.30)), true),
            real_material: false,
            ai_edits: vec![],
            scene: Some(1),
            beats: vec![],
            layers: vec![
                Layer {
                    id: "main".to_string(),
                    role: "base".to_string(),
                    region: [0.0, 0.0, 1.0, 1.0],
                    seen: None,
                },
                Layer {
                    id: "pip1".to_string(),
                    role: "pip".to_string(),
                    region: [0.6, 0.6, 0.4, 0.4],
                    seen: Some("a hand points at the hinge".to_string()),
                },
            ],
            transition_in: Some(TransitionIn {
                kind: TransitionKind::Dissolve,
                span: Some((11.8, 12.2)),
                direction: None,
                via: None,
                mode: None,
            }),
            keyframes: vec![(12.0, KeyframeRole::First), (20.9, KeyframeRole::Last)],
            frames: Frames::default(),
            verdict: "the product, turning".to_string(),
            body: "Seen: the box rotates; a picture-in-picture hand points at the hinge.\n\nInference: temporal warping at the edges marks this as generated; marked to confirm."
                .to_string(),
            tokens: 88,
        },
        ShotDetail {
            index: 3,
            start_s: 21.0,
            end_s: 30.0,
            camera: "static".to_string(),
            overlays: vec!["styled_text".to_string()],
            inferred: cls(
                Provenance::CodeRender,
                0.88,
                Some((Provenance::ScreenCapture, 0.05)),
                false,
            ),
            real_material: false,
            ai_edits: vec![],
            scene: Some(1),
            beats: vec![],
            layers: vec![],
            transition_in: Some(TransitionIn {
                kind: TransitionKind::JumpCut,
                span: None,
                direction: None,
                via: None,
                mode: None,
            }),
            keyframes: vec![],
            frames: Frames::default(),
            verdict: "the spec, on a card".to_string(),
            body: "Seen: a spec card builds line by line, flat colours, vector edges.".to_string(),
            tokens: 41,
        },
    ];
    Package {
        card,
        body,
        map,
        timeline,
        timeline_tokens: 210,
        scenes: vec![SceneSpan {
            n: 1,
            start_s: 0.0,
            end_s: 30.0,
            first_shot: 1,
            last_shot: 3,
            story: Some("one product, three ways".to_string()),
        }],
        scenes_tokens: 40,
        shots,
    }
}

fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fathom-videomd-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).expect("create temp dir");
    d
}

fn package_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for rel in [
        "VIDEO.md",
        "video/timeline.md",
        "video/scenes.md",
        "video/shots/01.md",
        "video/shots/02.md",
        "video/shots/03.md",
    ] {
        out.push((
            rel.to_string(),
            fs::read(dir.join(rel)).expect("read emitted file"),
        ));
    }
    out
}

#[test]
fn package_round_trip_is_byte_equal_and_valid() {
    let pkg = fixture_package();
    let a = tmp_dir("rt-a");
    let b = tmp_dir("rt-b");
    write_package(&a, &pkg).expect("write a");
    let back = read_package(&a).expect("read a");
    // Structural round-trip: everything but the card body (which gains
    // its single trailing newline from the file form) is exact.
    assert_eq!(back.card, pkg.card);
    assert_eq!(back.timeline, pkg.timeline);
    assert_eq!(back.shots, pkg.shots);
    assert_eq!(back.scenes, pkg.scenes);
    assert_eq!(back.map, pkg.map);
    assert_eq!(back.body.trim_end(), pkg.body.trim_end());
    // The read-back package validates clean, map paths included.
    let validated = read_package_validated(&a).expect("validated read");
    assert_eq!(validated.card.name, "sample-ref");
    // Second write is byte-identical to the first.
    write_package(&b, &back).expect("write b");
    assert_eq!(package_files(&a), package_files(&b));
    let _ = fs::remove_dir_all(&a);
    let _ = fs::remove_dir_all(&b);
}

#[test]
fn text_level_round_trips() {
    let pkg = fixture_package();
    let card_text = emit::emit_card(&pkg.card, &pkg.body).expect("emit card");
    let (card2, _) = parse::parse_card(&card_text).expect("parse card");
    assert_eq!(card2, pkg.card);
    let tl_text = emit::emit_timeline(&pkg.timeline, pkg.timeline_tokens).expect("emit timeline");
    let (tl2, tok2) = parse::parse_timeline(&tl_text).expect("parse timeline");
    assert_eq!(tl2, pkg.timeline);
    assert_eq!(tok2, pkg.timeline_tokens);
    let tl_text2 = emit::emit_timeline(&tl2, tok2).expect("re-emit timeline");
    assert_eq!(tl_text, tl_text2);
    for shot in &pkg.shots {
        let text = emit::emit_shot(shot).expect("emit shot");
        let back = parse::parse_shot(&text).expect("parse shot");
        assert_eq!(&back, shot);
        let text2 = emit::emit_shot(&back).expect("re-emit shot");
        assert_eq!(text, text2);
    }
}

#[test]
fn emitter_refuses_unsanitised_values() {
    let mut pkg = fixture_package();
    pkg.timeline[0].story = Some("a | b".to_string());
    let err = emit::emit_timeline(&pkg.timeline, 0).expect_err("must refuse");
    assert!(matches!(err, EmitError::IllegalChar { .. }));
    // The explicit sanitiser is the producer's remedy.
    let clean = emit::sanitize_timeline_value("a  |  b\n c");
    assert_eq!(clean, "a / b c");
}

#[test]
fn summary_json_carries_classes_and_events() {
    let pkg = fixture_package();
    let v = pkg.summary_json();
    assert_eq!(v["name"], "sample-ref");
    let shots = v["shots"].as_array().expect("shots array");
    assert_eq!(shots.len(), 3);
    assert_eq!(shots[0]["provenance"]["class"], "filmed");
    assert_eq!(shots[1]["provenance"]["class"], "generated");
    assert_eq!(shots[2]["provenance"]["class"], "coded");
    assert_eq!(shots[0]["detail"]["ai_edits"][0], "face_swap");
    assert_eq!(
        shots[0]["detail"]["beats"][0]["what"],
        "the lid starts to move"
    );
    assert_eq!(shots[1]["transition_in"], "dissolve");
}
