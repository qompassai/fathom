//! Spine interaction-grammar census: the pose-vs-timed split and
//! the timeline vocabulary over Spine skeleton JSON.
//!
//! Extends `census_spine_json` (which censuses structure) without
//! modifying it: this verb reuses its fail-closed parser and reads
//! the *interaction grammar* surface the Kotama interaction census
//! measured by hand (moondeep-alt-structure determinations,
//! 2026-12-01): 34 skeletons / 127 animations dividing into 63 held
//! expression poses at 0.00 s and 64 timed animations, with a
//! timeline vocabulary of slots 112 / bones 82 / attachments 59 /
//! drawOrder 2 / deform 0 animations.
//!
//! BLOCH: origin_lane=ntranch, content_label=sfw for the mechanism
//! — interaction grammar over a public format; no content crosses.
//! The Kotama payloads the census was proven on are NSFW-side and
//! do not cross; the fixtures below are synthetic documents
//! generated to the census record's counts, not Kotama payloads.
//!
//! Definitions, mechanical: an animation is a **held pose** when
//! its duration (last keyframe time, per the spine parser) is
//! exactly 0.0 s, and **timed** otherwise. The timeline vocabulary
//! counts, per top-level timeline section (`slots`, `bones`,
//! `attachments`, `drawOrder`, `deform`, `ik`, `transform`,
//! `path`, `events`), how many animations carry at least one
//! timeline of that section. `deform` is counted exactly like every
//! other section — a corpus reporting deform 0 asserts it from
//! measurement; a deform timeline present in the input is counted.
//!
//! Refusals propagate by name: a file the spine parser refuses
//! (format / version) or fails is listed in `refused_or_failed`
//! with its outcome, never silently dropped and never counted.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::spine::{Outcome, census_value, parse_spine_json};

/// The timeline sections the vocabulary reports, in report order.
pub const VOCABULARY_SECTIONS: &[&str] = &[
    "slots",
    "bones",
    "attachments",
    "drawOrder",
    "deform",
    "ik",
    "transform",
    "path",
    "events",
];

fn section_of(timeline_id: &str) -> &str {
    timeline_id.split('/').next().unwrap_or(timeline_id)
}

/// Aggregate a set of (file name, bytes) Spine documents into the
/// interaction-grammar census. Deterministic: files are processed
/// in the order given (callers sort).
pub fn aggregate(files: &[(String, Vec<u8>)]) -> Value {
    let mut per_file: Vec<Value> = Vec::new();
    let mut skeletons = 0usize;
    let mut animations = 0usize;
    let mut held_poses = 0usize;
    let mut timed = 0usize;
    let mut held_names: Vec<String> = Vec::new();
    let mut vocabulary: BTreeMap<String, usize> = VOCABULARY_SECTIONS
        .iter()
        .map(|s| (s.to_string(), 0))
        .collect();
    let mut refused: Vec<Value> = Vec::new();
    for (name, bytes) in files {
        let outcome = parse_spine_json(bytes);
        match &outcome {
            Outcome::Parsed(c) => {
                skeletons += 1;
                let mut file_held = 0usize;
                let mut file_timed = 0usize;
                for anim in &c.animations {
                    animations += 1;
                    if anim.duration == 0.0 {
                        held_poses += 1;
                        file_held += 1;
                        held_names.push(format!("{name}:{}", anim.name));
                    } else {
                        timed += 1;
                        file_timed += 1;
                    }
                    let mut sections: Vec<&str> = Vec::new();
                    for (id, _keys) in &anim.per_timeline {
                        let s = section_of(id);
                        if !sections.contains(&s) {
                            sections.push(s);
                        }
                    }
                    for s in sections {
                        *vocabulary.entry(s.to_string()).or_insert(0) += 1;
                    }
                }
                let mut entry = census_value(&outcome, bytes.len());
                entry["file"] = json!(name);
                entry["held_poses"] = json!(file_held);
                entry["timed_animations"] = json!(file_timed);
                per_file.push(entry);
            }
            _ => {
                let mut entry = census_value(&outcome, bytes.len());
                entry["file"] = json!(name);
                refused.push(entry);
            }
        }
    }
    held_names.sort();
    json!({
        "files": files.len(),
        "skeletons": skeletons,
        "animations": animations,
        "held_poses": held_poses,
        "timed_animations": timed,
        "held_pose_names": held_names,
        "timeline_vocabulary": vocabulary.iter().map(|(s, n)| json!({
            "section": s, "animations": n,
        })).collect::<Vec<_>>(),
        "refused_or_failed": refused,
        "per_file": per_file,
    })
}

fn collect_json_files(root: &Path, out: &mut Vec<std::path::PathBuf>) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            let mut paths: Vec<std::path::PathBuf> =
                entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
            paths.sort();
            for p in paths {
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|e| e == "json") {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
}

/// `census_spine_interaction_grammar` — the pose-vs-timed split and
/// timeline-vocabulary census over one Spine skeleton JSON file,
/// or every `.json` skeleton under a directory, in one aggregate.
pub fn census_spine_interaction_grammar(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat spine target {}: {error}", target.display()),
        )
    })?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    if metadata.is_dir() {
        let mut paths: Vec<std::path::PathBuf> = Vec::new();
        collect_json_files(&target, &mut paths);
        if paths.is_empty() {
            return Err(FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("no .json skeletons under {}", target.display()),
            ));
        }
        for p in &paths {
            let bytes = std::fs::read(p).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read spine target {}: {error}", p.display()),
                )
            })?;
            let name = p
                .strip_prefix(&target)
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/");
            files.push((name, bytes));
        }
    } else {
        let bytes = std::fs::read(&target).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot read spine target {}: {error}", target.display()),
            )
        })?;
        let name = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        files.push((name, bytes));
    }
    let census = aggregate(&files);
    let mut evidence_record = Evidence::new("census_spine_interaction_grammar", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new(
        "spine_interaction_grammar",
        Confidence::Observed,
        census,
    ));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    // One held pose (single key at t=0 on a slots timeline) and one
    // timed idle (bone keys to 2.67 s), Spine 4.1 layout.
    const MINI: &[u8] = br#"{"skeleton":{"hash":"abc","spine":"4.1.20"},
      "bones":[{"name":"root"}],
      "slots":[{"name":"s1","bone":"root"}],
      "skins":[{"name":"default","attachments":{"s1":{"a1":{"type":"region"}}}}],
      "animations":{
        "HAPPY":{"slots":{"s1":{"color":[{"time":0.0,"color":"ffffffff"}]}}},
        "idle":{"bones":{"root":{"translate":[{"time":0.0,"x":0.0},{"time":2.67,"x":0.0}]}}}}}"#;

    fn vocab(census: &Value) -> BTreeMap<String, usize> {
        census["timeline_vocabulary"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                (
                    v["section"].as_str().unwrap().to_string(),
                    v["animations"].as_u64().unwrap() as usize,
                )
            })
            .collect()
    }

    #[test]
    fn mini_splits_pose_from_timed() {
        let census = aggregate(&[("mini.json".into(), MINI.to_vec())]);
        assert_eq!(census["skeletons"], 1);
        assert_eq!(census["animations"], 2);
        assert_eq!(census["held_poses"], 1);
        assert_eq!(census["timed_animations"], 1);
        let v = vocab(&census);
        assert_eq!(v["slots"], 1);
        assert_eq!(v["bones"], 1);
        assert_eq!(v["deform"], 0);
    }

    // Positive control for the deform assertion: a fixture WITH a
    // deform timeline must count it — deform 0 in a corpus report
    // is measured, never hard-coded.
    #[test]
    fn planted_deform_is_counted() {
        let doc = br#"{"skeleton":{"spine":"4.1.20"},
          "bones":[{"name":"root"}],
          "slots":[{"name":"s1","bone":"root"}],
          "skins":[{"name":"default","attachments":{"s1":{"a1":{"type":"mesh","uvs":[0,0,1,1],"triangles":[0,1,2],"vertices":[0,0,1,1,2,2]}}}}],
          "animations":{"warp":{"deform":{"default":{"s1":{"a1":{"vertices":[{"time":0.0,"vertices":[0,0]},{"time":1.0,"vertices":[0,0]}]}}}}}}}"#;
        let census = aggregate(&[("warp.json".into(), doc.to_vec())]);
        assert_eq!(census["animations"], 1);
        assert_eq!(census["timed_animations"], 1);
        assert_eq!(vocab(&census)["deform"], 1);
    }

    #[test]
    fn refused_files_are_named_not_counted() {
        let old =
            br#"{"skeleton":{"spine":"3.8.99"},"bones":[],"slots":[],"skins":[],"animations":{}}"#;
        let census = aggregate(&[
            ("mini.json".into(), MINI.to_vec()),
            ("old.json".into(), old.to_vec()),
        ]);
        assert_eq!(census["skeletons"], 1);
        assert_eq!(census["animations"], 2);
        let refused = census["refused_or_failed"].as_array().unwrap();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0]["file"], "old.json");
        assert_eq!(refused[0]["outcome"], "refused_version");
        assert_eq!(refused[0]["version"], "3.8.99");
    }

    // ---- the Kotama positive control ----
    // A synthetic 34-skeleton / 127-animation corpus generated to
    // the interaction census record's counts: 63 held poses at
    // 0.00 s + 64 timed animations; timeline vocabulary slots 112,
    // bones 82, attachments 59, drawOrder 2, deform 0. The verb
    // must reproduce the split and the vocabulary mechanically.
    fn synthetic_kotama_corpus() -> Vec<(String, Vec<u8>)> {
        // Animation i (0..127): held iff i < 63. Section usage is
        // assigned by index arithmetic so the totals land exactly:
        // slots on the first 112, bones on the first 82,
        // attachments on the first 59, drawOrder on the first 2.
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut idx = 0usize;
        for skel in 0..34 {
            // 127 animations over 34 skeletons: 25 skeletons carry 4,
            // 9 carry 3 (25*4 + 9*3 = 127).
            let n = if skel < 25 { 4 } else { 3 };
            let mut anims = serde_json::Map::new();
            for _ in 0..n {
                let held = idx < 63;
                let last_t = if held { 0.0 } else { 2.67 };
                let mut anim = serde_json::Map::new();
                if idx < 112 {
                    anim.insert(
                        "slots".into(),
                        json!({"s1": {"color": [{"time": 0.0}, {"time": last_t}]}}),
                    );
                }
                if idx < 82 {
                    anim.insert(
                        "bones".into(),
                        json!({"root": {"rotate": [{"time": 0.0}, {"time": last_t}]}}),
                    );
                }
                if idx < 59 {
                    anim.insert(
                        "attachments".into(),
                        json!({"default": {"s1": {"a1": {"attachment": [{"time": 0.0}, {"time": last_t}]}}}}),
                    );
                }
                if idx < 2 {
                    anim.insert("drawOrder".into(), json!([{"time": 0.0}, {"time": last_t}]));
                }
                if anim.is_empty() {
                    // Animations past every vocabulary threshold still
                    // need a timeline: an events timeline.
                    anim.insert("events".into(), json!([{"time": 0.0}, {"time": last_t}]));
                }
                anims.insert(format!("anim{idx}"), Value::Object(anim));
                idx += 1;
            }
            let doc = json!({
                "skeleton": {"spine": "4.1.20"},
                "bones": [{"name": "root"}],
                "slots": [{"name": "s1", "bone": "root"}],
                "skins": [{"name": "default", "attachments": {"s1": {"a1": {"type": "region"}}}}],
                "animations": Value::Object(anims),
            });
            files.push((format!("skel{skel}.json"), doc.to_string().into_bytes()));
        }
        assert_eq!(idx, 127);
        files
    }

    #[test]
    fn kotama_record_corpus_reproduces() {
        let census = aggregate(&synthetic_kotama_corpus());
        assert_eq!(census["skeletons"], 34);
        assert_eq!(census["animations"], 127);
        assert_eq!(census["held_poses"], 63);
        assert_eq!(census["timed_animations"], 64);
        let v = vocab(&census);
        assert_eq!(v["slots"], 112);
        assert_eq!(v["bones"], 82);
        assert_eq!(v["attachments"], 59);
        assert_eq!(v["drawOrder"], 2);
        assert_eq!(v["deform"], 0);
        assert!(census["refused_or_failed"].as_array().unwrap().is_empty());
    }

    // The same synthetic corpus at Spine 4.2.20 (the Kotama corpus
    // of record's version): the widened gate must reproduce the
    // record's split and vocabulary identically.
    #[test]
    fn kotama_record_corpus_at_42_reproduces() {
        let files: Vec<(String, Vec<u8>)> = synthetic_kotama_corpus()
            .into_iter()
            .map(|(n, b)| {
                (
                    n,
                    String::from_utf8(b)
                        .unwrap()
                        .replace("4.1.20", "4.2.20")
                        .into_bytes(),
                )
            })
            .collect();
        let census = aggregate(&files);
        assert_eq!(census["skeletons"], 34);
        assert_eq!(census["animations"], 127);
        assert_eq!(census["held_poses"], 63);
        assert_eq!(census["timed_animations"], 64);
        let v = vocab(&census);
        assert_eq!(v["slots"], 112);
        assert_eq!(v["bones"], 82);
        assert_eq!(v["attachments"], 59);
        assert_eq!(v["drawOrder"], 2);
        assert_eq!(v["deform"], 0);
        assert!(census["refused_or_failed"].as_array().unwrap().is_empty());
    }

    // A 4.2 `physics` animation section is a real timeline section:
    // it is counted in the vocabulary like every other section.
    #[test]
    fn physics_section_counts_in_vocabulary_at_42() {
        let doc = br#"{"skeleton":{"spine":"4.2.20"},
          "bones":[{"name":"root"}],
          "slots":[{"name":"s1","bone":"root"}],
          "physics":[{"name":"p1","bone":"root"}],
          "skins":[{"name":"default","attachments":{"s1":{"a1":{"type":"region"}}}}],
          "animations":{"sway":{"physics":{"p1":{"wind":[{"time":0.0,"value":0.0},{"time":1.5,"value":3.0}]}}}}}"#;
        let census = aggregate(&[("sway.json".into(), doc.to_vec())]);
        assert_eq!(census["skeletons"], 1);
        assert_eq!(census["animations"], 1);
        assert_eq!(census["timed_animations"], 1);
        let v = vocab(&census);
        assert_eq!(v["physics"], 1);
        assert_eq!(v["deform"], 0);
    }

    // Planted control: 4.3 still refuses by name through the
    // aggregate — the widening stops at 4.2.x.
    #[test]
    fn version_43_refused_by_name_in_aggregate() {
        let doc =
            br#"{"skeleton":{"spine":"4.3.0"},"bones":[],"slots":[],"skins":[],"animations":{}}"#;
        let census = aggregate(&[("future.json".into(), doc.to_vec())]);
        assert_eq!(census["skeletons"], 0);
        let refused = census["refused_or_failed"].as_array().unwrap();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0]["outcome"], "refused_version");
        assert_eq!(refused[0]["version"], "4.3.0");
    }

    // ---- handler (the verb surface) ----
    fn run_grammar(test_name: &str, files: &[(&str, &[u8])]) -> Value {
        let root = std::env::temp_dir().join(format!(
            "fathom-spine-grammar-test-{}-{test_name}",
            std::process::id()
        ));
        let dir = root.join("game");
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in files {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": dir.to_string_lossy()});
        census_spine_interaction_grammar(&Registry::new(), &config, &args).unwrap()
    }

    #[test]
    fn handler_censuses_directory() {
        let value = run_grammar("dir", &[("mini.json", MINI)]);
        let text = value.to_string();
        assert!(text.contains("\"held_poses\":1"), "{text}");
        assert!(text.contains("\"timed_animations\":1"), "{text}");
    }

    #[test]
    fn handler_triple_run_byte_identical() {
        let files: &[(&str, &[u8])] = &[("mini.json", MINI)];
        let a = run_grammar("triple", files).to_string();
        let b = run_grammar("triple", files).to_string();
        let c = run_grammar("triple", files).to_string();
        assert_eq!(a, b);
        assert_eq!(b, c);
    }
}
