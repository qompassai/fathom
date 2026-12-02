//! Spine skeleton-data census (Spine 4.1 / 4.2 JSON).
//!
//! Clean-room parser for Esoteric Software's publicly documented
//! Spine JSON export format, landed from the Censor F-closure F3
//! standalone crate (`spine-census`, 2026-11-28) under the
//! game-lessons harvest (proving-ground sweep, W7 annex / W8 lane).
//!
//! BLOCH: origin_lane=ntranch (Censor programme), content_label=sfw
//! for the mechanism — a public-format census parser; the mechanism
//! and its reports carry no NSFW content. The Censor payloads the
//! parser was proven on are NSFW-side and do not cross; the fixtures
//! below are synthetic mini-documents, not Censor payloads.
//!
//! Fail-closed discipline, kept exactly from the F3 crate: a payload
//! counts as parsed only when the JSON document consumes the payload
//! exactly (trailing data fails) and the Spine version is supported.
//! A non-JSON payload (binary `.skel`) is `refused_format`; a JSON
//! payload with no Spine `skeleton` object is likewise
//! `refused_format` (it is not a Spine document); any unsupported
//! version is `refused_version` by name. Nothing is guessed.
//!
//! 4.2 support (2026-12-02, widened on evidence, not on the version
//! string alone — diffed against the official spine-runtimes 4.1
//! and 4.2 `SkeletonJson` readers and a full field census of the
//! 34-skeleton Kotama 4.2.20 corpus of record):
//! - Surfaces this census reads that are shape-identical in 4.2:
//!   `bones`/`slots` array counts, the `skins` array form
//!   (`{name, attachments:{slot:{att:{...}}}}`), `ik`/`transform`/
//!   `path` array counts, keyframe objects carrying `time`, and the
//!   animation sections `slots`/`bones`/`ik`/`transform`/`path`/
//!   `attachments`/`drawOrder`/`events` in their existing
//!   `{entity:{type:[keys]}}` / `{entity:[keys]}` shapes. Timeline
//!   *type* names are counted generically, so the 4.2 slot
//!   `rgba`/`rgb`/`alpha` splits and the 4.2 bone `translatex`/
//!   `translatey`/`scalex`/`scaley`/`shearx`/`sheary` splits count
//!   exactly as their 4.1 parents did.
//! - 4.2 additions this census now reads: the top-level `physics`
//!   constraint array (counted, like `ik`/`transform`/`path`) and
//!   the animation `physics` section (`{constraint:{type:[keys]}}`,
//!   types `reset`/`inertia`/`strength`/`damping`/`mass`/`wind`/
//!   `gravity`/`mix` per the 4.2 reader). A `physics` animation
//!   section in a 4.1 document still fails closed by name — it is
//!   not a 4.1 field.
//! - 4.2 renames that do not reach this census's surfaces: the bone
//!   setup field `transform` is `inherit` in 4.2 (bone fields are
//!   counted, never read) and the new bone `inherit` timeline rides
//!   the generic typed walk; the skeleton object's new
//!   `referenceScale` field is not a census surface (`hash`/`width`/
//!   `height` keep their 4.1 names).
//! - Retained superset, unchanged from the F3 reader: a top-level
//!   animation `deform` section is counted for both versions (in
//!   the official readers deform timelines live under
//!   `attachments`; the F3 shape stays accepted so the record's
//!   fixtures keep their meaning).

use serde_json::{Value, json};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

#[derive(Debug, Clone)]
pub struct AnimCensus {
    pub name: String,
    pub duration: f64,
    pub timelines: usize,
    pub keys: usize,
    pub keys_per_sec: Option<f64>,
    pub per_timeline: Vec<(String, usize)>,
}

#[derive(Debug, Clone)]
pub struct SkeletonCensus {
    pub version: String,
    pub hash: Option<String>,
    pub width: Option<f64>,
    pub height: Option<f64>,
    pub bones: usize,
    pub slots: usize,
    pub ik: usize,
    pub transform: usize,
    pub path: usize,
    pub physics: usize,
    pub skins: Vec<(String, usize)>, // (name, attachment count)
    pub animations: Vec<AnimCensus>,
}

#[derive(Debug)]
pub enum Outcome {
    Parsed(SkeletonCensus),
    RefusedVersion(String),
    RefusedFormat(String),
    Failed(String),
}

fn key_time(k: &Value) -> f64 {
    k.get("time").and_then(|t| t.as_f64()).unwrap_or(0.0)
}

// Count one timeline: a JSON array of keyframe objects.
fn count_timeline(
    arr: &Value,
    id: String,
    out: &mut Vec<(String, usize)>,
    duration: &mut f64,
    keys: &mut usize,
) -> Result<(), String> {
    let a = arr
        .as_array()
        .ok_or_else(|| format!("timeline {id} is not an array"))?;
    for k in a {
        if !k.is_object() {
            return Err(format!("timeline {id} has a non-object keyframe"));
        }
        let t = key_time(k);
        if t > *duration {
            *duration = t;
        }
    }
    *keys += a.len();
    out.push((id, a.len()));
    Ok(())
}

// Walk a {entity: {type: [keys]}} timeline group (bones, slots, path).
fn walk_typed(
    group: &Value,
    prefix: &str,
    out: &mut Vec<(String, usize)>,
    duration: &mut f64,
    keys: &mut usize,
) -> Result<(), String> {
    let m = group
        .as_object()
        .ok_or_else(|| format!("{prefix} group is not an object"))?;
    for (entity, types) in m {
        let tm = types
            .as_object()
            .ok_or_else(|| format!("{prefix}/{entity} is not an object"))?;
        for (ty, arr) in tm {
            count_timeline(arr, format!("{prefix}/{entity}/{ty}"), out, duration, keys)?;
        }
    }
    Ok(())
}

// Walk a {entity: [keys]} timeline group (ik, transform).
fn walk_direct(
    group: &Value,
    prefix: &str,
    out: &mut Vec<(String, usize)>,
    duration: &mut f64,
    keys: &mut usize,
) -> Result<(), String> {
    let m = group
        .as_object()
        .ok_or_else(|| format!("{prefix} group is not an object"))?;
    for (entity, arr) in m {
        count_timeline(arr, format!("{prefix}/{entity}"), out, duration, keys)?;
    }
    Ok(())
}

pub fn parse_spine_json(bytes: &[u8]) -> Outcome {
    // Format gate: JSON payloads start with '{' after whitespace.
    let first = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
    match first {
        Some(b'{') => {}
        Some(_) => {
            return Outcome::RefusedFormat(
                "non-JSON payload (binary .skel is not implemented by this reader)".into(),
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
    let skel = match root.get("skeleton").and_then(|s| s.as_object()) {
        Some(s) => s,
        None => {
            return Outcome::RefusedFormat(
                "JSON payload has no Spine skeleton object (not a Spine document)".into(),
            );
        }
    };
    let version = match skel.get("spine").and_then(|s| s.as_str()) {
        Some(s) => s.to_string(),
        None => return Outcome::Failed("missing skeleton.spine version string".into()),
    };
    // Version gate: this reader implements the Spine 4.1 and 4.2
    // JSON formats (see the module header for the evidenced delta).
    let mut parts = version.split('.');
    let minor = match (parts.next(), parts.next()) {
        (Some("4"), Some(m)) => m,
        _ => return Outcome::RefusedVersion(version),
    };
    let is_42 = match minor {
        "1" => false,
        "2" => true,
        _ => return Outcome::RefusedVersion(version),
    };
    let bones = match root.get("bones").and_then(|b| b.as_array()) {
        Some(a) => a.len(),
        None => return Outcome::Failed("missing bones array".into()),
    };
    let slots = match root.get("slots").and_then(|s| s.as_array()) {
        Some(a) => a.len(),
        None => return Outcome::Failed("missing slots array".into()),
    };
    let count_of = |k: &str| -> usize {
        root.get(k)
            .and_then(|x| x.as_array())
            .map_or(0, |a| a.len())
    };
    // Skins (4.1 JSON form: array of {name, attachments:{slot:{att:{...}}}}).
    let mut skins: Vec<(String, usize)> = Vec::new();
    match root.get("skins") {
        Some(Value::Array(arr)) => {
            for sk in arr {
                let name = sk
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("<unnamed>")
                    .to_string();
                let mut atts = 0usize;
                if let Some(slots_m) = sk.get("attachments").and_then(|a| a.as_object()) {
                    for (_slot, attm) in slots_m {
                        if let Some(m) = attm.as_object() {
                            atts += m.len();
                        }
                    }
                }
                skins.push((name, atts));
            }
        }
        Some(Value::Object(_)) => {
            return Outcome::Failed("skins in pre-3.8 object form; not the 4.1 layout".into());
        }
        _ => return Outcome::Failed("missing skins".into()),
    }
    // Animations.
    let mut animations: Vec<AnimCensus> = Vec::new();
    if let Some(anims) = root.get("animations") {
        let am = match anims.as_object() {
            Some(m) => m,
            None => return Outcome::Failed("animations is not an object".into()),
        };
        for (name, anim) in am {
            let ao = match anim.as_object() {
                Some(o) => o,
                None => return Outcome::Failed(format!("animation {name} is not an object")),
            };
            let mut per_timeline: Vec<(String, usize)> = Vec::new();
            let mut duration = 0.0f64;
            let mut keys = 0usize;
            for (section, val) in ao {
                let r = match section.as_str() {
                    "bones" | "slots" | "path" => {
                        walk_typed(val, section, &mut per_timeline, &mut duration, &mut keys)
                    }
                    "ik" | "transform" => {
                        walk_direct(val, section, &mut per_timeline, &mut duration, &mut keys)
                    }
                    // 4.2 physics timelines: {constraint:{type:[keys]}},
                    // the walk_typed shape. Not a 4.1 field: a 4.1
                    // document carrying it fails closed by name.
                    "physics" if is_42 => {
                        walk_typed(val, section, &mut per_timeline, &mut duration, &mut keys)
                    }
                    "physics" => {
                        Err("physics animation section is Spine 4.2; not in the 4.1 format".into())
                    }
                    // 4.1 attachment timelines: {skin:{slot:{att:{type:[keys]}}}}
                    "attachments" | "deform" => {
                        let mut err = Ok(());
                        if let Some(skins_m) = val.as_object() {
                            for (skin, slots_m) in skins_m {
                                if let Some(sm) = slots_m.as_object() {
                                    for (slot, atts_m) in sm {
                                        if let Some(am2) = atts_m.as_object() {
                                            for (att, types) in am2 {
                                                if let Some(tm) = types.as_object() {
                                                    for (ty, arr) in tm {
                                                        if let Err(e) = count_timeline(
                                                            arr,
                                                            format!(
                                                                "{section}/{skin}/{slot}/{att}/{ty}"
                                                            ),
                                                            &mut per_timeline,
                                                            &mut duration,
                                                            &mut keys,
                                                        ) {
                                                            err = Err(e);
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            err = Err(format!("{section} is not an object"));
                        }
                        err
                    }
                    "drawOrder" | "draworder" | "events" => count_timeline(
                        val,
                        section.clone(),
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                    ),
                    other => Err(format!("unknown animation section: {other}")),
                };
                if let Err(e) = r {
                    return Outcome::Failed(format!("animation {name}: {e}"));
                }
            }
            per_timeline.sort();
            let keys_per_sec = if duration > 0.0 {
                Some(keys as f64 / duration)
            } else {
                None
            };
            animations.push(AnimCensus {
                name: name.clone(),
                duration,
                timelines: per_timeline.len(),
                keys,
                keys_per_sec,
                per_timeline,
            });
        }
    }
    animations.sort_by(|a, b| a.name.cmp(&b.name));
    Outcome::Parsed(SkeletonCensus {
        version,
        hash: skel
            .get("hash")
            .and_then(|h| h.as_str())
            .map(str::to_string),
        width: skel.get("width").and_then(|x| x.as_f64()),
        height: skel.get("height").and_then(|x| x.as_f64()),
        bones,
        slots,
        ik: count_of("ik"),
        transform: count_of("transform"),
        path: count_of("path"),
        physics: count_of("physics"),
        skins,
        animations,
    })
}

/// The census as a JSON value, in the F3 record vocabulary
/// (`parsed_exact` / `refused_version` / `refused_format` / `failed`).
pub fn census_value(outcome: &Outcome, bytes_len: usize) -> Value {
    match outcome {
        Outcome::Parsed(c) => {
            let total_keys: usize = c.animations.iter().map(|a| a.keys).sum();
            json!({
                "outcome": "parsed_exact",
                "bytes": bytes_len,
                "version": c.version,
                "hash": c.hash,
                "width": c.width,
                "height": c.height,
                "bones": c.bones,
                "slots": c.slots,
                "ik": c.ik,
                "transform": c.transform,
                "path": c.path,
                "physics": c.physics,
                "skins": c.skins.iter().map(|(n, a)| json!({"name": n, "attachments": a})).collect::<Vec<_>>(),
                "animations_count": c.animations.len(),
                "total_keys": total_keys,
                "animations": c.animations.iter().map(|a| json!({
                    "name": a.name,
                    "duration": a.duration,
                    "timelines": a.timelines,
                    "keys": a.keys,
                    "keys_per_sec": a.keys_per_sec,
                    "per_timeline": a.per_timeline.iter().map(|(id, n)| json!({"id": id, "keys": n})).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            })
        }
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

/// `census_spine_json` — census one Spine 4.1 / 4.2 JSON skeleton file.
pub fn census_spine_json(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let bytes = std::fs::read(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read spine target {}: {error}", target.display()),
        )
    })?;
    let outcome = parse_spine_json(&bytes);
    let census = census_value(&outcome, bytes.len());
    let mut evidence_record = Evidence::new("census_spine_json", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new("spine_census", Confidence::Observed, census));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic mini fixture (provenance: the F3 crate's own test
    // fixture, a hand-written mini-document — not a Censor payload).
    const MINI: &[u8] = br#"{"skeleton":{"hash":"abc","spine":"4.1.20","width":100.0,"height":50.0},
      "bones":[{"name":"root"},{"name":"child","parent":"root"}],
      "slots":[{"name":"s1","bone":"root"}],
      "ik":[{"name":"ik1","bones":["child"],"target":"root"}],
      "skins":[{"name":"default","attachments":{"s1":{"a1":{"type":"region"}}}}],
      "animations":{"idle":{"bones":{"child":{"rotate":[{"time":0.0,"angle":0.0},{"time":0.5,"angle":10.0},{"time":1.0,"angle":0.0}]}},
                            "slots":{"s1":{"attachment":[{"time":0.0,"name":"a1"}]}}}}}"#;

    // ---- validation ----
    #[test]
    fn valid_mini_parses_exact() {
        match parse_spine_json(MINI) {
            Outcome::Parsed(c) => {
                assert_eq!(c.version, "4.1.20");
                assert_eq!(c.bones, 2);
                assert_eq!(c.slots, 1);
                assert_eq!(c.ik, 1);
                assert_eq!(c.skins.len(), 1);
                assert_eq!(c.skins[0].1, 1);
                assert_eq!(c.animations.len(), 1);
                let a = &c.animations[0];
                assert_eq!(a.duration, 1.0);
                assert_eq!(a.keys, 4);
                assert_eq!(a.timelines, 2);
                assert_eq!(a.keys_per_sec, Some(4.0));
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    #[test]
    fn duration_is_last_key_time() {
        // keyframe without explicit time counts as t=0
        let doc = br#"{"skeleton":{"spine":"4.1.0"},"bones":[],"slots":[],
          "skins":[{"name":"default"}],
          "animations":{"a":{"events":[{"name":"e"},{"time":2.5,"name":"e"}]}}}"#;
        match parse_spine_json(doc) {
            Outcome::Parsed(c) => {
                assert_eq!(c.animations[0].duration, 2.5);
                assert_eq!(c.animations[0].keys, 2);
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    // Synthetic 4.2 mini fixture: exercises every 4.2 surface this
    // census reads that differs from 4.1 — the top-level `physics`
    // array, the animation `physics` section, the bone `inherit`
    // timeline, a split `translatex` timeline, the slot `rgba`
    // timeline, and deform under `attachments`.
    const MINI42: &[u8] = br#"{"skeleton":{"hash":"def","spine":"4.2.20","width":10.0,"height":20.0,"referenceScale":100},
      "bones":[{"name":"root"},{"name":"hair","parent":"root","inherit":"onlyTranslation"}],
      "slots":[{"name":"s1","bone":"root"}],
      "physics":[{"name":"p1","bone":"hair"},{"name":"p2","bone":"hair"}],
      "skins":[{"name":"default","attachments":{"s1":{"a1":{"type":"region"}}}}],
      "animations":{"idle":{"bones":{"hair":{"inherit":[{"time":0.0,"inherit":"normal"},{"time":1.0,"inherit":"onlyTranslation"}],
                                              "translatex":[{"time":0.0,"value":0.0},{"time":1.0,"value":2.0}]}},
                            "slots":{"s1":{"rgba":[{"time":0.0,"color":"ffffffff"}]}},
                            "physics":{"p1":{"gravity":[{"time":0.0,"value":0.0},{"time":1.0,"value":1.0}],
                                              "reset":[{"time":1.0}]}},
                            "attachments":{"default":{"s1":{"a1":{"deform":[{"time":0.0,"vertices":[0,0]},{"time":1.0,"vertices":[0,0]}]}}}}}}}"#;

    #[test]
    fn valid_mini_42_parses_exact() {
        match parse_spine_json(MINI42) {
            Outcome::Parsed(c) => {
                assert_eq!(c.version, "4.2.20");
                assert_eq!(c.bones, 2);
                assert_eq!(c.slots, 1);
                assert_eq!(c.physics, 2);
                assert_eq!(c.skins.len(), 1);
                assert_eq!(c.skins[0].1, 1);
                assert_eq!(c.animations.len(), 1);
                let a = &c.animations[0];
                assert_eq!(a.duration, 1.0);
                assert_eq!(a.timelines, 6);
                assert_eq!(a.keys, 10);
                assert_eq!(a.keys_per_sec, Some(10.0));
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    // ---- adversarial ----
    #[test]
    fn truncated_refuses() {
        let half = &MINI[..MINI.len() / 2];
        assert!(matches!(
            parse_spine_json(half),
            Outcome::Failed(_) | Outcome::RefusedFormat(_)
        ));
    }

    #[test]
    fn wrong_version_refused_by_name() {
        let doc =
            br#"{"skeleton":{"spine":"3.8.99"},"bones":[],"slots":[],"skins":[],"animations":{}}"#;
        match parse_spine_json(doc) {
            Outcome::RefusedVersion(v) => assert_eq!(v, "3.8.99"),
            o => panic!("expected RefusedVersion, got {o:?}"),
        }
    }

    // Planted controls for the widened gate: the next versions up
    // still refuse by name — the widening is 4.2.x, not open-ended.
    #[test]
    fn version_43_and_50_refused_by_name() {
        for v in ["4.3.0", "5.0.0"] {
            let doc = format!(
                r#"{{"skeleton":{{"spine":"{v}"}},"bones":[],"slots":[],"skins":[],"animations":{{}}}}"#
            );
            match parse_spine_json(doc.as_bytes()) {
                Outcome::RefusedVersion(got) => assert_eq!(got, v),
                o => panic!("expected RefusedVersion({v}), got {o:?}"),
            }
        }
    }

    // A `physics` animation section is a 4.2 field; in a 4.1
    // document it keeps failing closed rather than being counted
    // under the wrong format's semantics.
    #[test]
    fn physics_section_in_41_fails_closed() {
        let doc = br#"{"skeleton":{"spine":"4.1.20"},"bones":[],"slots":[],
          "skins":[{"name":"default"}],
          "animations":{"a":{"physics":{"p1":{"gravity":[{"time":1.0,"value":1.0}]}}}}}"#;
        assert!(matches!(parse_spine_json(doc), Outcome::Failed(_)));
    }

    #[test]
    fn binary_garbage_refused_not_misparsed() {
        let bin: &[u8] = &[0x08, 0x00, 0x6b, 0x62, 0x63, 0x6c, 0x69, 0x03, 0x38, 0x2e];
        assert!(matches!(parse_spine_json(bin), Outcome::RefusedFormat(_)));
    }

    #[test]
    fn non_spine_json_refused_format() {
        let doc = br#"{"name":"not spine","items":[1,2,3]}"#;
        assert!(matches!(parse_spine_json(doc), Outcome::RefusedFormat(_)));
    }

    #[test]
    fn trailing_garbage_refuses() {
        let mut doc = MINI.to_vec();
        doc.extend_from_slice(b"{\"extra\":1}");
        assert!(matches!(parse_spine_json(&doc), Outcome::Failed(_)));
    }

    #[test]
    fn empty_refuses() {
        assert!(matches!(parse_spine_json(b""), Outcome::Failed(_)));
    }

    #[test]
    fn missing_version_fails_closed() {
        let doc = br#"{"skeleton":{},"bones":[],"slots":[],"skins":[]}"#;
        assert!(matches!(parse_spine_json(doc), Outcome::Failed(_)));
    }

    #[test]
    fn unknown_animation_section_fails_closed() {
        let doc = br#"{"skeleton":{"spine":"4.1.20"},"bones":[],"slots":[],
          "skins":[{"name":"default"}],
          "animations":{"a":{"mystery":[{"time":1.0}]}}}"#;
        assert!(matches!(parse_spine_json(doc), Outcome::Failed(_)));
    }

    // ---- handler (the verb surface) ----
    fn run_spine(test_name: &str, file_name: &str, bytes: &[u8]) -> Value {
        let root = std::env::temp_dir().join(format!(
            "fathom-spine-test-{}-{test_name}",
            std::process::id()
        ));
        let dir = root.join("game");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(file_name), bytes).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": dir.join(file_name).to_string_lossy()});
        census_spine_json(&Registry::new(), &config, &args).unwrap()
    }

    #[test]
    fn handler_censuses_mini_fixture() {
        let value = run_spine("mini", "mini.json", MINI);
        let text = value.to_string();
        assert!(text.contains("\"parsed_exact\""), "{text}");
        assert!(text.contains("\"bones\":2"), "{text}");
        assert!(text.contains("\"slots\":1"), "{text}");
        assert!(text.contains("\"total_keys\":4"), "{text}");
    }

    #[test]
    fn handler_triple_run_byte_identical() {
        let a = run_spine("triple", "mini.json", MINI).to_string();
        let b = run_spine("triple", "mini.json", MINI).to_string();
        let c = run_spine("triple", "mini.json", MINI).to_string();
        assert_eq!(a, b);
        assert_eq!(b, c);
    }

    #[test]
    fn handler_censuses_42_fixture() {
        let value = run_spine("mini42", "mini42.json", MINI42);
        let text = value.to_string();
        assert!(text.contains("\"parsed_exact\""), "{text}");
        assert!(text.contains("\"version\":\"4.2.20\""), "{text}");
        assert!(text.contains("\"physics\":2"), "{text}");
    }

    #[test]
    fn handler_refuses_wrong_version() {
        let doc =
            br#"{"skeleton":{"spine":"3.8.99"},"bones":[],"slots":[],"skins":[],"animations":{}}"#;
        let value = run_spine("version", "old.json", doc);
        let text = value.to_string();
        assert!(text.contains("\"refused_version\""), "{text}");
        assert!(text.contains("3.8.99"), "{text}");
    }
}
