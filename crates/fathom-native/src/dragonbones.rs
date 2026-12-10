//! DragonBones skeleton-data census (`*_ske.json`).
//!
//! Clean-room parser for the DragonBones JSON skeleton export
//! format (publicly documented by the DragonBones project), landed
//! from the W3 census follow-on (proving-ground harvest,
//! 2026-12-01): the Until_Chloe rig corpus was censused by hand as
//! a document (38 rigs / 1,520 bones / 559 slots / 195 animations);
//! this verb serves that census mechanically.
//!
//! BLOCH: origin_lane=ntranch, content_label=sfw for the mechanism
//! — a public-format census parser, on the `census_spine_json`
//! precedent: the mechanism and its reports carry no NSFW content.
//! The corpus the census was proven on is NSFW-side and does not
//! cross; the fixtures below are synthetic documents generated
//! from the census record's per-rig table, not corpus payloads.
//!
//! Fail-closed discipline, kept from the spine reader: a payload
//! counts as parsed only when the JSON document consumes the
//! payload exactly (trailing data fails) and the DragonBones
//! version is a published export version this reader implements
//! (4.5 / 5.0 / 5.5 / 5.6). A non-JSON payload is
//! `refused_format`; a JSON payload with no `armature` array is
//! likewise `refused_format` (it is not a DragonBones document);
//! any other version is `refused_version` by name. Nothing is
//! guessed.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

#[derive(Debug, Clone)]
pub struct AnimEntry {
    pub name: String,
    pub duration_frames: u64,
}

#[derive(Debug, Clone)]
pub struct ArmatureCensus {
    pub name: String,
    pub bones: usize,
    pub slots: usize,
    pub skins: usize,
    pub skin_displays: usize,
    pub ik: usize,
    pub animations: Vec<AnimEntry>,
}

#[derive(Debug, Clone)]
pub struct RigCensus {
    pub version: String,
    pub frame_rate: Option<u64>,
    pub armatures: Vec<ArmatureCensus>,
}

#[derive(Debug)]
pub enum Outcome {
    Parsed(RigCensus),
    RefusedVersion(String),
    RefusedFormat(String),
    Failed(String),
}

impl RigCensus {
    pub fn bones(&self) -> usize {
        self.armatures.iter().map(|a| a.bones).sum()
    }
    pub fn slots(&self) -> usize {
        self.armatures.iter().map(|a| a.slots).sum()
    }
    pub fn skins(&self) -> usize {
        self.armatures.iter().map(|a| a.skins).sum()
    }
    pub fn animations(&self) -> usize {
        self.armatures.iter().map(|a| a.animations.len()).sum()
    }
}

fn array_len(root: &Value, key: &str) -> Option<usize> {
    root.get(key).and_then(|v| v.as_array()).map(|a| a.len())
}

pub fn parse_dragonbones_json(bytes: &[u8]) -> Outcome {
    // Format gate: JSON payloads start with '{' after whitespace.
    let first = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
    match first {
        Some(b'{') => {}
        Some(_) => {
            return Outcome::RefusedFormat(
                "non-JSON payload (binary DragonBones .dbbin is not implemented by this reader)"
                    .into(),
            );
        }
        None => return Outcome::Failed("empty payload".into()),
    }
    // Exact consumption: from_slice errors on any trailing characters.
    let v: Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) => return Outcome::Failed(format!("json parse: {e}")),
    };
    let root = match v.as_object() {
        Some(m) => m,
        None => return Outcome::Failed("root is not an object".into()),
    };
    let armatures_v = match root.get("armature") {
        Some(a) => a,
        None => {
            return Outcome::RefusedFormat(
                "JSON payload has no DragonBones armature array (not a DragonBones document)"
                    .into(),
            );
        }
    };
    let armatures_a = match armatures_v.as_array() {
        Some(a) if !a.is_empty() => a,
        Some(_) => return Outcome::Failed("armature array is empty".into()),
        None => return Outcome::Failed("armature is not an array".into()),
    };
    let version = match root.get("version").and_then(|s| s.as_str()) {
        Some(s) => s.to_string(),
        None => return Outcome::Failed("missing DragonBones version string".into()),
    };
    // Version gate: the published DragonBones JSON export versions
    // this reader implements.
    let mut parts = version.split('.');
    let supported = matches!(
        (parts.next(), parts.next()),
        (Some("4"), Some("5")) | (Some("5"), Some("0" | "5" | "6"))
    );
    if !supported {
        return Outcome::RefusedVersion(version);
    }
    let frame_rate = root.get("frameRate").and_then(|x| x.as_u64());
    let mut armatures: Vec<ArmatureCensus> = Vec::new();
    for arm in armatures_a {
        let ao = match arm.as_object() {
            Some(o) => o,
            None => return Outcome::Failed("armature entry is not an object".into()),
        };
        let name = ao
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("<unnamed>")
            .to_string();
        let bones = match array_len(arm, "bone") {
            Some(n) => n,
            None => return Outcome::Failed(format!("armature {name} is missing its bone array")),
        };
        let slots = array_len(arm, "slot").unwrap_or(0);
        // Skins: [{name, slot: [{name, display: [...]}]}].
        let mut skins = 0usize;
        let mut skin_displays = 0usize;
        if let Some(skin_arr) = arm.get("skin").and_then(|s| s.as_array()) {
            skins = skin_arr.len();
            for skin in skin_arr {
                if let Some(slots_a) = skin.get("slot").and_then(|s| s.as_array()) {
                    for slot in slots_a {
                        if let Some(d) = slot.get("display").and_then(|d| d.as_array()) {
                            skin_displays += d.len();
                        }
                    }
                }
            }
        }
        let ik = array_len(arm, "ik").unwrap_or(0);
        let mut animations: Vec<AnimEntry> = Vec::new();
        if let Some(anim_arr) = arm.get("animation").and_then(|a| a.as_array()) {
            for anim in anim_arr {
                let aname = anim
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("<unnamed>")
                    .to_string();
                animations.push(AnimEntry {
                    name: aname,
                    duration_frames: anim.get("duration").and_then(|d| d.as_u64()).unwrap_or(0),
                });
            }
        }
        animations.sort_by(|a, b| a.name.cmp(&b.name));
        armatures.push(ArmatureCensus {
            name,
            bones,
            slots,
            skins,
            skin_displays,
            ik,
            animations,
        });
    }
    armatures.sort_by(|a, b| a.name.cmp(&b.name));
    Outcome::Parsed(RigCensus {
        version,
        frame_rate,
        armatures,
    })
}

/// One file's census as a JSON value, in the spine reader's
/// vocabulary (`parsed_exact` / `refused_version` / `refused_format`
/// / `failed`).
pub fn census_value(outcome: &Outcome, bytes_len: usize) -> Value {
    match outcome {
        Outcome::Parsed(c) => json!({
            "outcome": "parsed_exact",
            "bytes": bytes_len,
            "version": c.version,
            "frame_rate": c.frame_rate,
            "bones": c.bones(),
            "slots": c.slots(),
            "skins": c.skins(),
            "animations_count": c.animations(),
            "armatures": c.armatures.iter().map(|a| json!({
                "name": a.name,
                "bones": a.bones,
                "slots": a.slots,
                "skins": a.skins,
                "skin_displays": a.skin_displays,
                "ik": a.ik,
                "animations": a.animations.iter().map(|an| json!({
                    "name": an.name,
                    "duration_frames": an.duration_frames,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }),
        Outcome::RefusedVersion(v) => json!({
            "outcome": "refused_version",
            "bytes": bytes_len,
            "version": v,
        }),
        Outcome::RefusedFormat(r) => json!({
            "outcome": "refused_format",
            "bytes": bytes_len,
            "reason": r,
        }),
        Outcome::Failed(r) => json!({
            "outcome": "failed",
            "bytes": bytes_len,
            "reason": r,
        }),
    }
}

/// Aggregate a set of (file name, bytes) censuses into the corpus
/// census: totals plus the animation-kind vocabulary (rigs carrying
/// each animation name, and total occurrences). Deterministic:
/// files are processed in the order given (callers sort), and the
/// vocabulary is a BTreeMap.
pub fn aggregate(files: &[(String, Vec<u8>)]) -> Value {
    let mut per_file: Vec<Value> = Vec::new();
    let mut parsed = 0usize;
    let mut bones = 0usize;
    let mut slots = 0usize;
    let mut skins = 0usize;
    let mut animations = 0usize;
    // name -> (rigs carrying, occurrences)
    let mut vocab: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (name, bytes) in files {
        let outcome = parse_dragonbones_json(bytes);
        if let Outcome::Parsed(c) = &outcome {
            parsed += 1;
            bones += c.bones();
            slots += c.slots();
            skins += c.skins();
            animations += c.animations();
            let mut carried: Vec<String> = Vec::new();
            for arm in &c.armatures {
                for an in &arm.animations {
                    let e = vocab.entry(an.name.clone()).or_insert((0, 0));
                    e.1 += 1;
                    if !carried.contains(&an.name) {
                        carried.push(an.name.clone());
                    }
                }
            }
            for n in carried {
                vocab.get_mut(&n).unwrap().0 += 1;
            }
        }
        let mut entry = census_value(&outcome, bytes.len());
        entry["file"] = json!(name);
        per_file.push(entry);
    }
    json!({
        "files": files.len(),
        "parsed": parsed,
        "refused_or_failed": files.len() - parsed,
        "bones": bones,
        "slots": slots,
        "skins": skins,
        "animations": animations,
        "animation_vocabulary": vocab.iter().map(|(n, (rigs, occ))| json!({
            "name": n, "rigs": rigs, "occurrences": occ,
        })).collect::<Vec<_>>(),
        "per_file": per_file,
    })
}

fn collect_ske_files(root: &Path, out: &mut Vec<std::path::PathBuf>) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            let mut paths: Vec<std::path::PathBuf> =
                entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
            paths.sort();
            for p in paths {
                if p.is_dir() {
                    stack.push(p);
                } else if p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with("_ske.json"))
                {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
}

/// `census_dragonbones` — census one DragonBones `*_ske.json` rig
/// file, or every `*_ske.json` under a directory, in one aggregate.
pub fn census_dragonbones(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "cannot stat dragonbones target {}: {error}",
                target.display()
            ),
        )
    })?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    if metadata.is_dir() {
        let mut paths: Vec<std::path::PathBuf> = Vec::new();
        collect_ske_files(&target, &mut paths);
        if paths.is_empty() {
            return Err(FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("no *_ske.json rigs under {}", target.display()),
            ));
        }
        for p in &paths {
            let bytes = std::fs::read(p).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read dragonbones target {}: {error}", p.display()),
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
                format!(
                    "cannot read dragonbones target {}: {error}",
                    target.display()
                ),
            )
        })?;
        let name = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        files.push((name, bytes));
    }
    let census = aggregate(&files);
    let mut evidence_record = Evidence::new("census_dragonbones", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new(
        "dragonbones_census",
        Confidence::Observed,
        census,
    ));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic mini fixture: a hand-written mini-document in the
    // DragonBones 5.6 export layout — not a corpus payload.
    const MINI: &[u8] =
        br#"{"frameRate":24,"name":"mini","version":"5.6","compatibleVersion":"5.6",
      "armature":[{"name":"mini","type":"Armature","frameRate":24,
        "bone":[{"name":"root"},{"name":"child","parent":"root"}],
        "slot":[{"name":"s1","parent":"root"}],
        "skin":[{"name":"","slot":[{"name":"s1","display":[{"name":"img","type":"image"}]}]}],
        "animation":[{"name":"Idle","duration":60,"playTimes":0},
                     {"name":"Attack A","duration":30,"playTimes":1}]}]}"#;

    #[test]
    fn valid_mini_parses_exact() {
        match parse_dragonbones_json(MINI) {
            Outcome::Parsed(c) => {
                assert_eq!(c.version, "5.6");
                assert_eq!(c.frame_rate, Some(24));
                assert_eq!(c.bones(), 2);
                assert_eq!(c.slots(), 1);
                assert_eq!(c.skins(), 1);
                assert_eq!(c.animations(), 2);
                assert_eq!(c.armatures[0].skin_displays, 1);
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    // ---- adversarial ----
    #[test]
    fn wrong_version_refused_by_name() {
        let doc = br#"{"version":"9.9","armature":[{"name":"x","bone":[]}]}"#;
        match parse_dragonbones_json(doc) {
            Outcome::RefusedVersion(v) => assert_eq!(v, "9.9"),
            o => panic!("expected RefusedVersion, got {o:?}"),
        }
    }

    #[test]
    fn spine_document_refused_format() {
        // A Spine JSON is valid JSON but not a DragonBones document:
        // it must refuse by format, never misparse.
        let doc = br#"{"skeleton":{"spine":"4.1.20"},"bones":[],"slots":[],"skins":[]}"#;
        assert!(matches!(
            parse_dragonbones_json(doc),
            Outcome::RefusedFormat(_)
        ));
    }

    #[test]
    fn binary_garbage_refused_not_misparsed() {
        let bin: &[u8] = &[0x08, 0x00, 0x6b, 0x62, 0x63, 0x6c, 0x69, 0x03];
        assert!(matches!(
            parse_dragonbones_json(bin),
            Outcome::RefusedFormat(_)
        ));
    }

    #[test]
    fn trailing_garbage_refuses() {
        let mut doc = MINI.to_vec();
        doc.extend_from_slice(b"{\"extra\":1}");
        assert!(matches!(parse_dragonbones_json(&doc), Outcome::Failed(_)));
    }

    #[test]
    fn empty_refuses() {
        assert!(matches!(parse_dragonbones_json(b""), Outcome::Failed(_)));
    }

    #[test]
    fn missing_version_fails_closed() {
        let doc = br#"{"armature":[{"name":"x","bone":[]}]}"#;
        assert!(matches!(parse_dragonbones_json(doc), Outcome::Failed(_)));
    }

    #[test]
    fn missing_bone_array_fails_closed() {
        let doc = br#"{"version":"5.6","armature":[{"name":"x"}]}"#;
        assert!(matches!(parse_dragonbones_json(doc), Outcome::Failed(_)));
    }

    // ---- the W3 positive control ----
    // A synthetic 38-rig corpus generated from the W3 census
    // record's per-rig table (rig -> bones / slots / animation
    // names with durations, DRAGONBONES-GRAMMAR-CENSUS.md). The
    // parser must reproduce the record's totals mechanically:
    // 38 rigs, 1,520 bones, 559 slots, 38 skins, 195 animations,
    // and the full animation-kind vocabulary table.
    const W3_RIGS: &[(&str, usize, usize, &[&str])] = &[
        (
            "Baba",
            38,
            9,
            &["Attack", "Damage", "Idle", "Idle Weak", "Skill"],
        ),
        ("Bonemask", 19, 9, &["Attack", "Damage", "Idle", "Skill"]),
        (
            "ChampionGoblin",
            38,
            13,
            &["Attack A", "Attack B", "Attack C", "Damage", "Idle"],
        ),
        (
            "ColossalCrow",
            20,
            7,
            &["Attack", "Damage", "Idle", "Idle Weak", "Skill"],
        ),
        (
            "Conglomerate",
            220,
            16,
            &["Attack A", "Attack B", "Damage", "Idle"],
        ),
        (
            "Contiturtle",
            14,
            8,
            &["Attack A", "Attack B", "Attack C", "Damage", "Idle"],
        ),
        (
            "DAidarabotchi",
            15,
            10,
            &["Attack", "Damage", "Idle", "Skill"],
        ),
        (
            "Dagon",
            36,
            18,
            &["Attack A", "Attack B", "Attack C", "Damage", "Idle"],
        ),
        (
            "DragonKnightSlime",
            13,
            4,
            &["Attack A", "Attack B", "Damage", "Idle"],
        ),
        (
            "DreamSlime",
            14,
            15,
            &[
                "Attack A", "Attack B", "Attack D", "Attack E", "Attack F", "AttackC", "Damage",
                "Idle",
            ],
        ),
        (
            "EarthHorse",
            31,
            11,
            &["Attack A", "Attack B", "Attack C", "Damage", "Idle"],
        ),
        (
            "Elirabeth",
            29,
            9,
            &["Attack A", "Attack B", "Attack C", "Damage", "Idle"],
        ),
        (
            "Flynn",
            33,
            12,
            &[
                "Attack",
                "Damage",
                "Idle",
                "Skill Special",
                "Skill Special B",
                "Skill Special C",
            ],
        ),
        ("ForestBee", 16, 12, &["Attack A", "Damage", "Idle"]),
        ("ForestFox", 40, 17, &["Attack A", "Damage", "Idle"]),
        ("ForestScorpion", 53, 16, &["Attack A", "Damage", "Idle"]),
        ("ForestWolf", 38, 17, &["Attack A", "Damage", "Idle"]),
        (
            "Garm",
            33,
            9,
            &[
                "Attack A", "Attack B", "Attack C", "Attack D", "Damage", "Idle",
            ],
        ),
        ("Ghost", 9, 3, &["Attack A", "Damage", "Idle"]),
        (
            "Grunt",
            21,
            9,
            &["Attack A", "Attack B", "Attack C", "Damage", "Idle"],
        ),
        ("HedgehogGunner", 26, 7, &["Attack A", "Damage", "Idle"]),
        (
            "HunterSlime",
            18,
            10,
            &[
                "Attack A", "Attack B", "Attack C", "Attack D", "Damage", "Idle",
            ],
        ),
        (
            "Jubokko",
            19,
            6,
            &[
                "Attack", "Damage", "Idle", "Skill", "Skill B", "Skill C", "Skill D",
            ],
        ),
        (
            "Karkinos",
            32,
            12,
            &[
                "Attack A", "Attack B", "Attack C", "Attack D", "Attack E", "Damage", "Idle",
            ],
        ),
        (
            "Kitsune",
            28,
            17,
            &[
                "Attack A", "Attack B", "Attack C", "Attack D", "Attack E", "Attack F", "Attack G",
                "Attack H", "Attack I", "Attack J", "Damage", "Idle",
            ],
        ),
        ("Mageshroom", 21, 8, &["Attack A", "Damage", "Idle"]),
        (
            "Midas",
            319,
            162,
            &["Attack A", "Attack B", "Attack C", "Damage", "Idle"],
        ),
        ("Mimic", 7, 4, &["Attack A", "Damage", "Idle"]),
        (
            "MythicalStag",
            31,
            9,
            &[
                "Attack A", "Attack B", "Attack C", "Attack D", "Damage", "Idle",
            ],
        ),
        (
            "Ogmios",
            31,
            11,
            &["Attack A", "Attack B", "Attack C", "Damage", "Idle"],
        ),
        (
            "OgreOut",
            30,
            18,
            &[
                "Attack A", "Attack B", "Attack C", "Attack D", "Attack E", "Damage", "Idle",
            ],
        ),
        (
            "Overmind",
            22,
            6,
            &[
                "Attack A", "Attack B", "Attack C", "Attack D", "Attack E", "Damage", "Idle",
            ],
        ),
        (
            "Radulac",
            46,
            10,
            &[
                "Attack A", "Attack B", "Attack C", "Attack D", "Damage", "Idle",
            ],
        ),
        (
            "Ravus",
            22,
            11,
            &["Attack A", "Attack B", "Attack C", "Damage", "Idle"],
        ),
        (
            "Soulless",
            19,
            8,
            &["Attack A", "Attack B", "Attack C", "Attack D", "Idle"],
        ),
        (
            "Wolfbull",
            29,
            8,
            &[
                "Attack A", "Attack B", "Attack C", "Attack D", "Damage", "Idle",
            ],
        ),
        (
            "ZodiacAries",
            61,
            14,
            &["Attack", "Damage", "Idle", "IdleWeak", "Skill"],
        ),
        (
            "ZodiacCancer",
            29,
            14,
            &[
                "Attack A", "Attack B", "Attack C", "Attack E", "Damage", "Idle",
            ],
        ),
    ];

    fn synthetic_rig(bones: usize, slots: usize, anims: &[&str]) -> Vec<u8> {
        let bone_json: Vec<Value> = (0..bones)
            .map(|i| json!({"name": format!("bone{i}")}))
            .collect();
        let slot_json: Vec<Value> = (0..slots)
            .map(|i| json!({"name": format!("slot{i}"), "parent": "bone0"}))
            .collect();
        let anim_json: Vec<Value> = anims
            .iter()
            .map(|n| json!({"name": n, "duration": 60}))
            .collect();
        json!({
            "frameRate": 24, "version": "5.6",
            "armature": [{
                "name": "rig", "type": "Armature",
                "bone": bone_json, "slot": slot_json,
                "skin": [{"name": "", "slot": []}],
                "animation": anim_json,
            }],
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn w3_record_corpus_reproduces() {
        let files: Vec<(String, Vec<u8>)> = W3_RIGS
            .iter()
            .map(|(name, b, s, a)| (format!("{name}_ske.json"), synthetic_rig(*b, *s, a)))
            .collect();
        let census = aggregate(&files);
        assert_eq!(census["files"], 38);
        assert_eq!(census["parsed"], 38);
        assert_eq!(census["bones"], 1520);
        assert_eq!(census["slots"], 559);
        assert_eq!(census["skins"], 38);
        assert_eq!(census["animations"], 195);
        let vocab: BTreeMap<String, usize> = census["animation_vocabulary"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                (
                    v["name"].as_str().unwrap().to_string(),
                    v["rigs"].as_u64().unwrap() as usize,
                )
            })
            .collect();
        let expected: BTreeMap<String, usize> = [
            ("Idle", 38),
            ("Damage", 37),
            ("Attack A", 31),
            ("Attack B", 23),
            ("Attack C", 20),
            ("Attack D", 11),
            ("Attack", 7),
            ("Skill", 6),
            ("Attack E", 6),
            ("Idle Weak", 2),
            ("Attack F", 2),
            ("AttackC", 1),
            ("Skill Special", 1),
            ("Skill Special B", 1),
            ("Skill Special C", 1),
            ("Skill B", 1),
            ("Skill C", 1),
            ("Skill D", 1),
            ("Attack G", 1),
            ("Attack H", 1),
            ("Attack I", 1),
            ("Attack J", 1),
            ("IdleWeak", 1),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
        assert_eq!(vocab, expected);
    }

    // ---- handler (the verb surface) ----
    fn run_db(test_name: &str, files: &[(&str, &[u8])]) -> Value {
        let root = std::env::temp_dir().join(format!(
            "fathom-dragonbones-test-{}-{test_name}",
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
        census_dragonbones(&Registry::new(), &config, &args).unwrap()
    }

    #[test]
    fn handler_censuses_directory() {
        let value = run_db("dir", &[("mini_ske.json", MINI)]);
        let text = value.to_string();
        assert!(text.contains("\"parsed_exact\""), "{text}");
        assert!(text.contains("\"bones\":2"), "{text}");
        assert!(text.contains("\"animations\":2"), "{text}");
    }

    #[test]
    fn handler_triple_run_byte_identical() {
        let files: &[(&str, &[u8])] = &[("mini_ske.json", MINI)];
        let a = run_db("triple", files).to_string();
        let b = run_db("triple", files).to_string();
        let c = run_db("triple", files).to_string();
        assert_eq!(a, b);
        assert_eq!(b, c);
    }
}
