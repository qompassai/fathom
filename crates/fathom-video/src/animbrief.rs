//! Brief generators over a retained animation census
//! (anim-census lane, 2026-12-03):
//! `build_animation_rebuild_brief` and
//! `build_animation_original_brief`.
//!
//! The rebuild brief maps each census axis to the estate
//! technique that replicates it — the document a rebuild lane
//! works from, written BEFORE the rebuild is attempted, so the
//! data-kind gap the Wrenna dance exposed (sparse authored
//! source vs dense estimation attempt) is a planning fact, not
//! a post-mortem. The original brief abstracts the source's
//! style/content GRAMMAR only — tempo, phrase structure,
//! channel inventory, shading and camera grammar — for
//! authoring a unique animation in that grammar; it carries an
//! explicit no-copied-motion-data statement and never the
//! source's poses, keys, curves, or per-frame values.
//!
//! Both briefs are deterministic functions of the retained
//! census artefact: same census in, byte-identical brief out.

use serde_json::{Value, json};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::registry::{Registry, require_str};

use crate::anim::{census_digest, census_dir, load_census, validate_census_id};

pub const REBUILD_FORMAT: &str = "fathom-anim-rebuild-brief/1";
pub const ORIGINAL_FORMAT: &str = "fathom-anim-original-brief/1";

fn axis_verdict(census: &Value, axis: &str) -> String {
    census
        .pointer(&format!("/axes/{axis}/verdict"))
        .and_then(Value::as_str)
        .unwrap_or("unobserved")
        .to_string()
}

fn axis_evidence_f64(census: &Value, axis: &str, key: &str) -> Option<f64> {
    census
        .pointer(&format!("/axes/{axis}/evidence/{key}"))
        .and_then(Value::as_f64)
}

fn retain_brief(
    config: &Config,
    census_id: &str,
    suffix: &str,
    brief: &Value,
) -> Result<String, FathomError> {
    let dir = census_dir(config)?;
    let path = dir.join(format!("{census_id}.{suffix}.json"));
    let text = serde_json::to_string_pretty(brief).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot serialize the brief artefact: {error}"),
        )
    })?;
    std::fs::write(&path, text).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot retain the brief artefact: {error}"),
        )
    })?;
    Ok(path.display().to_string())
}

fn brief_header(format: &str, census: &Value, tool: &str) -> Value {
    json!({
        "format": format,
        "census_id": census["census_id"],
        "producer": {
            "tool": tool,
            "provider": "video",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "source_census": {
            "subject_sha256": census["subject"]["sha256"],
            "document_digest": census["document_digest"],
            "route_inference": census["route_inference"]["verdict"],
        },
    })
}

fn unobserved_axes(census: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(axes) = census["axes"].as_object() {
        for (name, axis) in axes {
            if matches!(
                axis["verdict"].as_str(),
                Some("unobserved" | crate::anim::FACE_DECODE_FAILED)
            ) {
                out.push(name.clone());
            }
        }
    }
    out.sort();
    out
}

// ----------------------------------------------------------------
// Rebuild brief.
// ----------------------------------------------------------------

pub fn build_animation_rebuild_brief(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let census_id = require_str(args, "census_id")?;
    validate_census_id(census_id)?;
    let census = load_census(config, census_id)?;

    let data_kind = axis_verdict(&census, "data_kind");
    let groove = axis_verdict(&census, "groove");
    let secondary = axis_verdict(&census, "secondary_motion");
    let face = axis_verdict(&census, "face_track");
    let camera = axis_verdict(&census, "camera");
    let shading = axis_verdict(&census, "shading");
    let route = census["route_inference"]["verdict"]
        .as_str()
        .unwrap_or("undetermined")
        .to_string();

    let mut technique_map: Vec<Value> = Vec::new();
    let mut present: Vec<String> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut unevidenced: Vec<String> = Vec::new();
    let mut rig_needs: Vec<String> = Vec::new();

    // Data kind: the axis the whole lane turns on.
    let (data_technique, data_note) = match data_kind.as_str() {
        "sparse_authored" => (
            "Decimate to key poses on the phrase grid, then authored re-interpolation (Bézier-class curves) and a per-channel hand-finishing pass with a changelog; freeze the result as torogao-motion-clip/2 data.",
            "The source is sparse hand-authored key data. Rebuilding it with per-frame estimation reproduces the wrong data KIND; no cleanup pass crosses that gap (Wrenna dance v1, 2026-12-03).",
        ),
        "dense_estimation" => (
            "Do not polish the estimate. Re-derive the performance from the estimation's own reference material, or author fresh sparse data; per-frame estimated curves may seed proportions and timing only.",
            "The source artefact is itself dense per-frame estimation: held gaps and spread jerk are its signature. A rebuild at the source's apparent fidelity requires going back past the estimate to authored data.",
        ),
        "code_authored" => (
            "Re-author the generating curves/clip directly (code-as-animation): the source IS clip data, so the rebuild is a new clip authored to the same channel inventory, frozen as torogao-motion-clip/2.",
            "Exact-duplicate frame structure marks plate/clip data rendered by a deterministic performer.",
        ),
        _ => (
            "Data kind unresolved: commission a pose-track census of the source's own track artefact (fathom-pose-track/1) before choosing a rebuild route.",
            "The video-native signature did not separate the data kind; choosing a route now would be guessing.",
        ),
    };
    technique_map.push(json!({
        "axis": "data_kind",
        "source_verdict": data_kind,
        "estate_technique": data_technique,
        "note": data_note,
    }));
    present.push("body motion (data kind per census)".into());

    // Groove.
    match groove.as_str() {
        "present" => {
            let bpm = axis_evidence_f64(&census, "groove", "bpm_at_best").unwrap_or(0.0);
            technique_map.push(json!({
                "axis": "groove",
                "source_verdict": "present",
                "estate_technique": format!(
                    "Author the groove as a first-class channel: root/hip bounce locked to the beat grid at {bpm:.1} BPM inside the clip data, present from the first key pass — never left to emerge from body keys."
                ),
                "note": "The estate's v1 dance rebuild held the hips at the rest plane; the groove channel was entirely absent and the render read dead for it.",
            }));
            present.push("groove channel (beat-locked root bounce)".into());
        }
        "absent" => {
            technique_map.push(json!({
                "axis": "groove",
                "source_verdict": "absent",
                "estate_technique": "No groove channel exists in the source; a faithful rebuild adds none. (If the rebuild target is a DIFFERENT, grooved source, census that source instead.)",
                "note": "Groove absence in an estimation-class source is a known failure mode of the estimation route, not of the performance it estimated.",
            }));
            missing.push("groove channel".into());
        }
        other => {
            technique_map.push(json!({
                "axis": "groove",
                "source_verdict": other,
                "estate_technique": "Groove unresolved on the video evidence; settle it from the source's audio beat grid or its track artefact before the key pass.",
                "note": "A groove channel authored on a guess reads as noise; an absent one reads as dead. The census must settle which.",
            }));
            unevidenced.push("groove channel".into());
        }
    }

    // Secondary motion.
    match secondary.as_str() {
        "physics_like" => {
            technique_map.push(json!({
                "axis": "secondary_motion",
                "source_verdict": "physics_like",
                "estate_technique": "VRMC_springBone-parameter chains for hair and skirt, simulated over the FINISHED body motion, then baked and frozen into the clip. Tune chain parameters per garment against the source's coupling character; the simulation never ships live.",
                "note": "Blender-side rigid-body physics does not reproduce the PMX-class spring behaviour this signature comes from; springBone parameters are the estate's transfer route.",
            }));
            present.push("secondary motion (hair/skirt, physics-like coupling)".into());
            rig_needs.push(
                "spring-chain anchors on hair and skirt bones, with per-chain stiffness/damping parameter slots".into(),
            );
        }
        "absent" => {
            technique_map.push(json!({
                "axis": "secondary_motion",
                "source_verdict": "absent",
                "estate_technique": "The source's hair/skirt shells are undriven. A parity rebuild authors secondary motion anyway (spring chains as above) and records the addition as a deliberate fidelity decision, not a replication.",
                "note": "Undriven shells are the estimation route's most visible tell after the groove gap.",
            }));
            missing.push("secondary motion (hair/skirt undriven)".into());
            rig_needs.push(
                "spring-chain anchors on hair and skirt bones (absent from the source's rig surface)".into(),
            );
        }
        other => {
            technique_map.push(json!({
                "axis": "secondary_motion",
                "source_verdict": other,
                "estate_technique": "Secondary coupling indeterminate on the video evidence (arm crossings pollute the bands); settle from a pose-track census or a garment-region re-census before rig work.",
                "note": "Do not extend the rig for a channel the evidence has not established.",
            }));
            unevidenced.push("secondary motion coupling class".into());
        }
    }

    // Face track.
    match face.as_str() {
        "authored_present" => {
            technique_map.push(json!({
                "axis": "face_track",
                "source_verdict": "authored_present",
                "estate_technique": "Author the face as a SEPARATE track pass after the body: blink/wink/brow/vowel morph channels keyed on their own grid, independent of body keys. Audit the rig's morph inventory against the PMX morph taxonomy first; extend the rig where the taxonomy has channels the rig lacks.",
                "note": "In the source's pipeline class the face track is authored separately from the body track; folding it into body keying loses exactly the events the census measured.",
            }));
            present.push("face track (authored morph events)".into());
            rig_needs.push(
                "face morph inventory audit against the PMX taxonomy (blink L/R, wink, brow, vowel set); additive morph extension where the audit finds gaps".into(),
            );
        }
        "flat_or_absent" => {
            technique_map.push(json!({
                "axis": "face_track",
                "source_verdict": "flat_or_absent",
                "estate_technique": "The source presents a face but performs nothing with it. A parity rebuild authors the face track the source lacks (separate pass, as above) and records it as a fidelity decision.",
                "note": "A tracked face with zero step events over its close-up window is a bound-but-undriven face surface.",
            }));
            missing.push("face performance (face framed but no morph events)".into());
            rig_needs.push("face morph channels bound and driven (audit first)".into());
        }
        "absent_not_framed" => {
            technique_map.push(json!({
                "axis": "face_track",
                "source_verdict": "absent_not_framed",
                "estate_technique": "The source never frames the head through its close-up window, so no face performance exists to replicate in this span. Census a face-framing span or the track artefact before planning face work.",
                "note": "This is a statement about framing, not about the performer's face rig.",
            }));
            unevidenced.push("face performance (head not framed in the analyzed span)".into());
        }
        crate::anim::FACE_DECODE_FAILED => {
            technique_map.push(json!({
                "axis": "face_track",
                "source_verdict": crate::anim::FACE_DECODE_FAILED,
                "estate_technique": "The census could not decode its face window, so it never looked at the face. Re-run the census before planning face work.",
                "note": "This is a tool failure, not a statement about the source.",
            }));
            unevidenced
                .push("face performance (the census failed to decode its face window)".into());
        }
        other => {
            technique_map.push(json!({
                "axis": "face_track",
                "source_verdict": other,
                "estate_technique": "Face track unobserved on this span; do not plan face work from this census alone.",
                "note": "Unobserved is recorded as an unknown, never upgraded to a verdict.",
            }));
            unevidenced.push("face performance (unobserved)".into());
        }
    }

    // Camera.
    let camera_technique = match camera.as_str() {
        "locked" => {
            "Locked camera: replicate the framing exactly; any camera move in the rebuild is a new decision, not data."
        }
        "authored_push_in" => {
            "Authored camera track: a smooth push-in on the phrase grid, keyed like any other channel and frozen with the clip."
        }
        "authored_move" => {
            "Authored camera track: keyed moves on the phrase grid, frozen with the clip."
        }
        "handheld_or_unstable" => {
            "The camera path is unstable/handheld-class; decide deliberately whether the rebuild keeps that character (authored noise on the camera track) or stabilises — do not inherit it by accident."
        }
        _ => {
            "Mixed camera grammar: segment the rebuild's camera work per phrase and key each segment's move deliberately."
        }
    };
    technique_map.push(json!({
        "axis": "camera",
        "source_verdict": camera,
        "estate_technique": camera_technique,
        "note": "Camera verdict from global-shift path character and subject-extent trend.",
    }));
    if camera != "locked" && camera != "unobserved" {
        present.push("camera track (authored moves)".into());
    }

    // Shading.
    let shading_technique = match shading.as_str() {
        "toon_banded" => {
            "Toon shading: banded ramp on the estate toon model, flat colour regions with stepped shadow bands."
        }
        "flat_shaded" => {
            "Flat shading: unlit/flat colour surfaces (plate or COLOR_2-class flats); match the palette discipline, not a lit render."
        }
        "smooth_gradient" => {
            "Smooth/PBR-class shading: continuous gradients; the estate lit route, with the toon model stood down."
        }
        _ => "Mixed shading: read per-region from the source and match region by region.",
    };
    technique_map.push(json!({
        "axis": "shading",
        "source_verdict": shading,
        "estate_technique": shading_technique,
        "note": "Shading class from subject-masked luma structure (dominant levels, flat-block fraction).",
    }));

    // Pose-track inventory, when the census carries one.
    if let Some(inventory) = census.pointer("/axes/pose_track_inventory/evidence") {
        for class in ["face", "secondary", "finger", "body"] {
            if let Some(row) = inventory.get(class) {
                let active = row["active_channels"].as_u64().unwrap_or(0);
                let total = row["channels"].as_u64().unwrap_or(0);
                if total > 0 {
                    if active > 0 {
                        present.push(format!(
                            "pose-track {class} channels ({active}/{total} active)"
                        ));
                    } else {
                        missing.push(format!(
                            "pose-track {class} channels present but inactive (0/{total})"
                        ));
                    }
                }
            }
        }
        technique_map.push(json!({
            "axis": "pose_track_inventory",
            "source_verdict": "supplied",
            "estate_technique": "The supplied track artefact's channel inventory is censused in the source census; author the rebuild to the ACTIVE channel set, and treat present-but-inactive channels as rig surface to bind, not data to copy.",
            "note": "Track-file evidence describes the file, not the video; it sharpens, never overrides, the video-native axes.",
        }));
    } else {
        unevidenced.push("finger/hand channels (no pose track supplied; not readable from video at census scale)".into());
        rig_needs.push(
            "hand/finger channel audit against the source's track artefact or rig census before promising hand fidelity".into(),
        );
    }

    let finishing_stages = json!([
        "1. Key-pose pass: decimate/author to key poses on the phrase grid (the data-kind step; everything else is downstream of it)",
        "2. Authored re-interpolation between keys; no per-frame data survives this stage",
        "3. Groove channel authored on the beat grid (where the census found one)",
        "4. Secondary motion: spring chains simulated over finished body motion, baked",
        "5. Face track pass: morph channels authored separately, expression proof per estate rule 10 (judged-size stills, mechanism named)",
        "6. Hand-finishing pass: animator-grade finish over the frozen curves, per-beat/per-channel changelog",
        "7. Freeze as torogao-motion-clip/2; twin-run determinism gate (byte-identical freeze)",
        "8. Media-QA battery over the render; verdict pack for the Owner's eye (frames captioned by class)",
    ]);
    let gates = json!([
        "twin-run determinism: the frozen clip and the census artefacts reproduce byte-identically",
        "data-kind self-check: census the REBUILD's render with this same tool — its data_kind axis must read as the authored class the brief specified, not the estimation class",
        "media-QA battery passes on the shipped render",
        "verdict pack to the Owner's eye before any keeper claim",
    ]);

    let mut brief = brief_header(REBUILD_FORMAT, &census, "build_animation_rebuild_brief");
    brief["route_to_replicate"] = json!(route);
    brief["technique_map"] = json!(technique_map);
    brief["channels"] = json!({
        "present": present,
        "missing": missing,
        "unevidenced": unevidenced,
    });
    brief["rig_extension_needs"] = json!(rig_needs);
    brief["finishing_stages"] = finishing_stages;
    brief["gates"] = gates;
    brief["reading"] = json!(
        "Every technique line traces to a census axis verdict with its confidence and measured evidence in the source census; where the census recorded an unknown, this brief says what would settle it instead of guessing."
    );
    let digest = census_digest(&brief);
    brief["document_digest"] = json!(digest);
    let path = retain_brief(config, census_id, "rebuild", &brief)?;

    let mut evidence = Evidence::new("build_animation_rebuild_brief", "video");
    evidence.add_finding(Finding::new(
        "source_census",
        Confidence::Derived,
        json!({
            "census_id": census_id,
            "census_digest": census["document_digest"],
            "route_inference": route,
        }),
    ));
    evidence.add_finding(Finding::new(
        "anim_rebuild_brief",
        Confidence::Inferred,
        json!({
            "format": REBUILD_FORMAT,
            "document_digest": digest,
            "retained_path": path,
            "brief": brief,
        }),
    ));
    for axis in unobserved_axes(&census) {
        evidence.add_unknown(
            format!("census_axis_{axis}"),
            "the source census left this axis unobserved; the brief flags it rather than planning from it",
        );
    }
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// Original brief (clean-room): grammar only, no motion data.
// ----------------------------------------------------------------

pub fn build_animation_original_brief(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let census_id = require_str(args, "census_id")?;
    validate_census_id(census_id)?;
    let census = load_census(config, census_id)?;

    let data_kind = axis_verdict(&census, "data_kind");
    let groove = axis_verdict(&census, "groove");
    let secondary = axis_verdict(&census, "secondary_motion");
    let face = axis_verdict(&census, "face_track");
    let camera = axis_verdict(&census, "camera");
    let shading = axis_verdict(&census, "shading");
    let cadence = axis_verdict(&census, "cadence");
    let cuts = census
        .pointer("/axes/camera/evidence/cuts")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let fps = census["media"]["fps"].as_f64().unwrap_or(0.0);
    let duration_s = census["media"]["duration_s"].as_f64().unwrap_or(0.0);
    let width = census["media"]["width"].as_u64().unwrap_or(0);
    let height = census["media"]["height"].as_u64().unwrap_or(0);

    let tempo = if groove == "present" {
        json!({
            "bpm": axis_evidence_f64(&census, "groove", "bpm_at_best"),
            "basis": "the source's groove channel locks to this beat; an original in this grammar is choreographed on the same grid with NEW steps",
        })
    } else {
        json!({
            "bpm": Value::Null,
            "basis": "no beat-locked groove was measured in the source; set the original's tempo from its own music",
        })
    };

    let mut inventory: Vec<String> = vec![
        "body motion authored as sparse keys with authored interpolation (the grammar's data kind), whatever the original's subject".into(),
    ];
    if groove == "present" {
        inventory.push("a dedicated groove channel on the beat grid".into());
    }
    if secondary == "physics_like" {
        inventory.push("spring-chain secondary motion (hair/garment class) simulated over finished body motion and baked".into());
    }
    if face == "authored_present" {
        inventory
            .push("a separately authored face track (blink/wink/brow/vowel morph class)".into());
    }
    if camera != "locked" && camera != "unobserved" {
        inventory.push("an authored camera track in the source's camera grammar".into());
    }

    let mut brief = brief_header(ORIGINAL_FORMAT, &census, "build_animation_original_brief");
    brief["no_copied_motion_data"] = json!(true);
    brief["method_statement"] = json!(
        "This brief abstracts the source work's style and content GRAMMAR from census measurements — tempo, phrase structure, channel inventory, shading class, camera grammar. It contains no pose, key, curve, timing-of-a-specific-move, or per-frame value from the source. The animation it commissions is authored fresh: analysis informs WHAT KIND of thing to author, never WHAT the source did."
    );
    brief["grammar"] = json!({
        "tempo": tempo,
        "format": {
            "fps": fps,
            "width": width,
            "height": height,
            "duration_s": duration_s,
            "aspect": if height > 0 { format!("{}:{}", width, height) } else { String::new() },
        },
        "cadence_class": cadence,
        "data_kind_grammar": data_kind,
        "phrase_structure": {
            "cuts_in_source": cuts,
            "note": "segment the original on its own phrase boundaries; the source's cut COUNT is a grammar fact (single-take vs edited), its cut POINTS are not copied",
        },
        "channel_inventory_to_author": inventory,
        "shading_class": shading,
        "camera_grammar": camera,
    });
    brief["authoring_directives"] = json!([
        "Choreograph new movement: no step, gesture, or phrase from the source is reproduced; similarity lives at the grammar level (tempo, channel set, shading, camera grammar) only",
        "Author in the grammar's data kind from the first pass (sparse keys + authored interpolation for an authored-class grammar) — do not estimate from the source video",
        "Freeze the finished animation as estate clip data with the twin-run determinism gate",
        "Census the finished original with this same tool: its axes should match the grammar above, while its motion content is its own",
    ]);
    let digest = census_digest(&brief);
    brief["document_digest"] = json!(digest);
    let path = retain_brief(config, census_id, "original", &brief)?;

    let mut evidence = Evidence::new("build_animation_original_brief", "video");
    evidence.add_finding(Finding::new(
        "source_census",
        Confidence::Derived,
        json!({
            "census_id": census_id,
            "census_digest": census["document_digest"],
        }),
    ));
    evidence.add_finding(Finding::new(
        "anim_original_brief",
        Confidence::Inferred,
        json!({
            "format": ORIGINAL_FORMAT,
            "document_digest": digest,
            "retained_path": path,
            "no_copied_motion_data": true,
            "brief": brief,
        }),
    ));
    for axis in unobserved_axes(&census) {
        evidence.add_unknown(
            format!("census_axis_{axis}"),
            "the source census left this axis unobserved; the original brief's grammar omits it rather than inventing it",
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_census() -> Value {
        json!({
            "format": "fathom-anim-census/1",
            "census_id": "ac_0123456789abcdef",
            "document_digest": "deadbeef",
            "subject": {"sha256": "abc", "path": "x.mp4", "size_bytes": 1},
            "media": {"fps": 60.0, "duration_s": 21.6, "width": 720, "height": 1280},
            "route_inference": {"verdict": "mmd_class_authored_pipeline"},
            "axes": {
                "data_kind": {"verdict": "sparse_authored", "confidence": 0.9, "evidence": {}},
                "groove": {"verdict": "present", "confidence": 0.9, "evidence": {"bpm_at_best": 152.0}},
                "secondary_motion": {"verdict": "physics_like", "confidence": 0.8, "evidence": {}},
                "face_track": {"verdict": "authored_present", "confidence": 0.8, "evidence": {}},
                "camera": {"verdict": "authored_move", "confidence": 0.6, "evidence": {"cuts": 0}},
                "shading": {"verdict": "toon_banded", "confidence": 0.65, "evidence": {}},
                "cadence": {"verdict": "full_rate", "confidence": 0.8, "evidence": {}},
            },
        })
    }

    #[test]
    fn validation_axis_reads() {
        let census = sample_census();
        assert_eq!(axis_verdict(&census, "data_kind"), "sparse_authored");
        assert_eq!(axis_verdict(&census, "nonexistent"), "unobserved");
        assert_eq!(
            axis_evidence_f64(&census, "groove", "bpm_at_best"),
            Some(152.0)
        );
        assert!(unobserved_axes(&census).is_empty());
    }

    #[test]
    fn adversarial_a_failed_face_window_is_not_an_evidenced_axis() {
        let mut census = sample_census();
        census["axes"]["face_track"]["verdict"] = json!(crate::anim::FACE_DECODE_FAILED);
        assert_eq!(unobserved_axes(&census), ["face_track"]);
    }
}
