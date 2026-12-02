//! GLB rig-pack census (glTF 2.0 binary, pack level).
//!
//! Clean-room reader for the publicly documented glTF 2.0 binary
//! container (GLB: 12-byte header, JSON chunk, optional BIN chunk),
//! censusing a whole *pack* — every `.glb` under a target directory —
//! where `inspect_gltf_model` censuses one model. Per GLB: skin count
//! with per-skin joint counts, mesh/node counts, morph-target total,
//! and per-animation name, channel count, and clip duration read from
//! the animation samplers' time-accessor min/max (the header-parse
//! instrument of record for the W3 rig-pack census, 2026-12-01).
//!
//! BLOCH: origin_lane=ntranch (proving-ground harvest W3),
//! content_label=sfw for the mechanism — a public-format census; the
//! mechanism and its reports carry counts, names and durations only,
//! never mesh payloads or game content. Fixtures are synthetic.
//!
//! Fail-closed: a GLB whose header, chunk table or JSON does not
//! parse is `refused` BY NAME (file name + reason) in the pack
//! report — never skipped, never guessed. A truncated GLB refuses
//! by name. Non-GLB files in the tree are ignored by extension,
//! named in `ignored_non_glb` count only.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{ARCHIVE_TARGET_BYTES_MAX, GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

#[derive(Debug, Clone, PartialEq)]
pub struct ClipCensus {
    pub name: String,
    pub channels: usize,
    pub duration_seconds: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GlbCensus {
    pub skins: usize,
    pub skin_joint_counts: Vec<usize>,
    pub meshes: usize,
    pub nodes: usize,
    pub morph_targets_total: usize,
    pub animations: Vec<ClipCensus>,
}

#[derive(Debug)]
pub enum GlbOutcome {
    Parsed(GlbCensus),
    Refused(String),
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse one GLB's JSON chunk (shared by the pack census and the
/// VRM verifier). The BIN chunk is never read.
pub fn parse_glb_json(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() < 12 {
        return Err(format!(
            "truncated GLB: {} bytes, header alone needs 12",
            bytes.len()
        ));
    }
    if &bytes[0..4] != b"glTF" {
        return Err("bad magic: not a GLB (glTF binary) file".into());
    }
    let version = u32le(bytes, 4).ok_or("truncated GLB header")?;
    if version != 2 {
        return Err(format!(
            "unsupported GLB version {version} (reader is glTF 2.0)"
        ));
    }
    let declared = u32le(bytes, 8).ok_or("truncated GLB header")? as usize;
    if declared != bytes.len() {
        return Err(format!(
            "truncated or padded GLB: header declares {declared} bytes, file carries {}",
            bytes.len()
        ));
    }
    let chunk_len = u32le(bytes, 12).ok_or("truncated GLB: no chunk header")? as usize;
    if bytes.len() < 20 || &bytes[16..20] != b"JSON" {
        return Err("first GLB chunk is not JSON".into());
    }
    let json_end = 20usize.saturating_add(chunk_len);
    let json_bytes = bytes.get(20..json_end).ok_or_else(|| {
        format!("truncated GLB: JSON chunk declares {chunk_len} bytes, file ends early")
    })?;
    serde_json::from_slice(json_bytes).map_err(|e| format!("GLB JSON chunk does not parse: {e}"))
}

/// Parse one GLB's JSON chunk and census it. Clip durations come
/// from accessor min/max in the JSON.
pub fn parse_glb(bytes: &[u8]) -> GlbOutcome {
    let root: Value = match parse_glb_json(bytes) {
        Ok(v) => v,
        Err(r) => return GlbOutcome::Refused(r),
    };
    let arr_len = |k: &str| {
        root.get(k)
            .and_then(|v| v.as_array())
            .map_or(0, |a| a.len())
    };
    let mut skin_joint_counts = Vec::new();
    if let Some(skins) = root.get("skins").and_then(|v| v.as_array()) {
        for sk in skins {
            skin_joint_counts.push(
                sk.get("joints")
                    .and_then(|j| j.as_array())
                    .map_or(0, |a| a.len()),
            );
        }
    }
    let mut morph_targets_total = 0usize;
    if let Some(meshes) = root.get("meshes").and_then(|v| v.as_array()) {
        for m in meshes {
            if let Some(prims) = m.get("primitives").and_then(|p| p.as_array()) {
                for p in prims {
                    morph_targets_total += p
                        .get("targets")
                        .and_then(|t| t.as_array())
                        .map_or(0, |a| a.len());
                }
            }
        }
    }
    // Accessor max of a sampler input accessor = clip end time.
    let accessors = root.get("accessors").and_then(|v| v.as_array());
    let mut animations = Vec::new();
    if let Some(anims) = root.get("animations").and_then(|v| v.as_array()) {
        for a in anims {
            let name = a
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("<unnamed>")
                .to_string();
            let channels = a
                .get("channels")
                .and_then(|c| c.as_array())
                .map_or(0, |c| c.len());
            let mut duration = 0.0f64;
            if let Some(samplers) = a.get("samplers").and_then(|s| s.as_array()) {
                for s in samplers {
                    let t = s
                        .get("input")
                        .and_then(|i| i.as_u64())
                        .and_then(|input| accessors.and_then(|accs| accs.get(input as usize)))
                        .and_then(|acc| acc.get("max"))
                        .and_then(|m| m.as_array())
                        .and_then(|max| max.first())
                        .and_then(|t| t.as_f64());
                    if let Some(t) = t
                        && t > duration
                    {
                        duration = t;
                    }
                }
            }
            animations.push(ClipCensus {
                name,
                channels,
                duration_seconds: duration,
            });
        }
    }
    animations.sort_by(|a, b| a.name.cmp(&b.name));
    GlbOutcome::Parsed(GlbCensus {
        skins: skin_joint_counts.len(),
        skin_joint_counts,
        meshes: arr_len("meshes"),
        nodes: arr_len("nodes"),
        morph_targets_total,
        animations,
    })
}

fn census_value(name: &str, outcome: &GlbOutcome, bytes_len: usize) -> Value {
    match outcome {
        GlbOutcome::Parsed(c) => json!({
            "file": name,
            "outcome": "parsed",
            "bytes": bytes_len,
            "skins": c.skins,
            "skin_joint_counts": c.skin_joint_counts,
            "meshes": c.meshes,
            "nodes": c.nodes,
            "morph_targets_total": c.morph_targets_total,
            "animations": c.animations.iter().map(|a| json!({
                "name": a.name, "channels": a.channels,
                "duration_seconds": a.duration_seconds,
            })).collect::<Vec<_>>(),
        }),
        GlbOutcome::Refused(r) => json!({
            "file": name,
            "outcome": "refused",
            "bytes": bytes_len,
            "reason": r,
        }),
    }
}

fn walk_glbs(dir: &Path, depth: usize, out: &mut Vec<PathBuf>, ignored: &mut usize) {
    if depth > GAME_WALK_DEPTH_MAX || out.len() >= GAME_WALK_FILES_MAX {
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            walk_glbs(&p, depth + 1, out, ignored);
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("glb"))
        {
            if out.len() < GAME_WALK_FILES_MAX {
                out.push(p);
            }
        } else {
            *ignored += 1;
        }
    }
}

/// `census_glb_rigpack` — pack-level census over every GLB under a directory.
pub fn census_glb_rigpack(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    if !target.is_dir() {
        return Err(FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("glb rigpack target {} is not a directory", target.display()),
        ));
    }
    let mut files = Vec::new();
    let mut ignored = 0usize;
    walk_glbs(&target, 0, &mut files, &mut ignored);
    files.sort();
    let mut per_file = Vec::new();
    let (mut parsed, mut refused) = (0usize, 0usize);
    let (mut tot_skins, mut tot_joints, mut tot_morphs, mut tot_clips) =
        (0usize, 0usize, 0usize, 0usize);
    for f in &files {
        let name = f
            .strip_prefix(&target)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = match std::fs::read(f) {
            Ok(b) => b,
            Err(e) => {
                refused += 1;
                per_file.push(json!({"file": name, "outcome": "refused", "reason": format!("unreadable: {e}")}));
                continue;
            }
        };
        let outcome = parse_glb(&bytes);
        if let GlbOutcome::Parsed(c) = &outcome {
            parsed += 1;
            tot_skins += c.skins;
            tot_joints += c.skin_joint_counts.iter().sum::<usize>();
            tot_morphs += c.morph_targets_total;
            tot_clips += c.animations.len();
        } else {
            refused += 1;
        }
        per_file.push(census_value(&name, &outcome, bytes.len()));
    }
    let census = json!({
        "files_found": files.len(),
        "parsed": parsed,
        "refused": refused,
        "ignored_non_glb": ignored,
        "totals": {
            "skins": tot_skins, "joints": tot_joints,
            "morph_targets": tot_morphs, "animations": tot_clips,
        },
        "files": per_file,
    });
    let mut evidence_record = Evidence::new("census_glb_rigpack", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new(
        "glb_rigpack_census",
        Confidence::Observed,
        census,
    ));
    Ok(evidence_record.to_value())
}

/// Build a minimal GLB from a JSON document (test fixtures only;
/// no BIN chunk needed: durations ride on accessor min/max).
#[cfg(test)]
pub(crate) fn make_glb(doc: &Value) -> Vec<u8> {
    let mut j = serde_json::to_vec(doc).unwrap();
    while !j.len().is_multiple_of(4) {
        j.push(b' ');
    }
    let total = 12 + 8 + j.len();
    let mut out = Vec::new();
    out.extend_from_slice(b"glTF");
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&(j.len() as u32).to_le_bytes());
    out.extend_from_slice(b"JSON");
    out.extend_from_slice(&j);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn godette_doc() -> Value {
        json!({
            "asset": {"version": "2.0"},
            "nodes": (0..234).map(|i| json!({"name": format!("n{i}")})).collect::<Vec<_>>(),
            "meshes": [{"primitives": [{"attributes": {"POSITION": 0}}]}],
            "skins": [{"joints": (0..227).collect::<Vec<_>>() }],
        })
    }

    fn an_angle_doc() -> Value {
        let clips = [
            ("Idle", 3.30),
            ("Idle 2", 8.37),
            ("Walk", 1.20),
            ("Start and Stop Walking", 3.77),
        ];
        let mut accessors = Vec::new();
        let mut animations = Vec::new();
        for (i, (name, dur)) in clips.iter().enumerate() {
            accessors.push(json!({"min": [0.0], "max": [dur]}));
            animations.push(json!({
                "name": name,
                "channels": (0..195).map(|_| json!({"sampler": 0, "target": {"node": 0, "path": "rotation"}})).collect::<Vec<_>>(),
                "samplers": [{"input": i, "output": 0}],
            }));
        }
        let skins: Vec<Value> = [52usize, 11, 2, 2, 2, 4, 4, 9, 2, 12]
            .iter()
            .map(|n| json!({"joints": (0..*n).collect::<Vec<_>>()}))
            .collect();
        json!({
            "asset": {"version": "2.0"},
            "nodes": (0..90).map(|i| json!({"name": format!("n{i}")})).collect::<Vec<_>>(),
            "meshes": (0..10).map(|_| json!({"primitives": [{"attributes": {"POSITION": 0}}]})).collect::<Vec<_>>(),
            "skins": skins,
            "accessors": accessors,
            "animations": animations,
        })
    }

    // Positive controls: the W3 census numbers of record.
    #[test]
    fn control_godette_227_joints() {
        match parse_glb(&make_glb(&godette_doc())) {
            GlbOutcome::Parsed(c) => {
                assert_eq!(c.skins, 1);
                assert_eq!(c.skin_joint_counts, vec![227]);
                assert_eq!(c.nodes, 234);
                assert_eq!(c.morph_targets_total, 0);
                assert!(c.animations.is_empty());
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    #[test]
    fn control_an_angle_clips() {
        match parse_glb(&make_glb(&an_angle_doc())) {
            GlbOutcome::Parsed(c) => {
                assert_eq!(c.skins, 10);
                assert_eq!(c.skin_joint_counts[0], 52);
                assert_eq!(c.animations.len(), 4);
                let by_name = |n: &str| c.animations.iter().find(|a| a.name == n).unwrap();
                assert_eq!(by_name("Idle").duration_seconds, 3.30);
                assert_eq!(by_name("Idle 2").duration_seconds, 8.37);
                assert_eq!(by_name("Walk").duration_seconds, 1.20);
                assert_eq!(by_name("Start and Stop Walking").duration_seconds, 3.77);
                for a in &c.animations {
                    assert_eq!(a.channels, 195);
                }
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    #[test]
    fn control_outfits_4x53_zero_morphs() {
        let doc = json!({
            "asset": {"version": "2.0"},
            "nodes": (0..258).map(|i| json!({"name": format!("n{i}")})).collect::<Vec<_>>(),
            "meshes": (0..24).map(|_| json!({"primitives": [{"attributes": {"POSITION": 0}}]})).collect::<Vec<_>>(),
            "skins": (0..4).map(|_| json!({"joints": (0..53).collect::<Vec<_>>()})).collect::<Vec<_>>(),
            "accessors": [{"min": [0.0], "max": [1.0]}],
            "animations": [{"name": "Take 01",
                "channels": (0..240).map(|_| json!({"sampler": 0, "target": {"node": 0, "path": "rotation"}})).collect::<Vec<_>>(),
                "samplers": [{"input": 0, "output": 0}]}],
        });
        match parse_glb(&make_glb(&doc)) {
            GlbOutcome::Parsed(c) => {
                assert_eq!(c.skin_joint_counts, vec![53, 53, 53, 53]);
                assert_eq!(c.morph_targets_total, 0);
                assert_eq!(c.animations[0].channels, 240);
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    // Adversarial: a truncated GLB refuses, by name at the handler.
    #[test]
    fn truncated_refuses() {
        let full = make_glb(&godette_doc());
        let half = &full[..full.len() / 2];
        assert!(matches!(parse_glb(half), GlbOutcome::Refused(_)));
        let bad_magic = vec![0u8; 64];
        assert!(matches!(parse_glb(&bad_magic), GlbOutcome::Refused(_)));
        assert!(matches!(parse_glb(b"gl"), GlbOutcome::Refused(_)));
    }

    fn run_pack(test_name: &str, files: &[(&str, Vec<u8>)]) -> Value {
        let root = std::env::temp_dir().join(format!(
            "fathom-glbpack-test-{}-{test_name}",
            std::process::id()
        ));
        let dir = root.join("pack");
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
        census_glb_rigpack(&Registry::new(), &config, &args).unwrap()
    }

    #[test]
    fn handler_pack_totals_and_truncated_named() {
        let good = make_glb(&godette_doc());
        let mut trunc = make_glb(&an_angle_doc());
        trunc.truncate(trunc.len() / 3);
        let value = run_pack("mixed", &[("godette.glb", good), ("broken.glb", trunc)]);
        let text = value.to_string();
        assert!(text.contains("\"parsed\":1"), "{text}");
        assert!(text.contains("\"refused\":1"), "{text}");
        assert!(text.contains("broken.glb"), "{text}");
        assert!(text.contains("\"joints\":227"), "{text}");
    }

    #[test]
    fn handler_triple_run_byte_identical() {
        let files = [("godette.glb", make_glb(&godette_doc()))];
        let a = run_pack("triple", &files).to_string();
        let b = run_pack("triple", &files).to_string();
        let c = run_pack("triple", &files).to_string();
        assert_eq!(a, b);
        assert_eq!(b, c);
    }
}
