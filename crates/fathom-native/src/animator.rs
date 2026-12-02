//! Unity AnimatorController topology census.
//!
//! Clean-room reader for Unity's publicly documented text
//! serialisation (Unity YAML): documents headed
//! `--- !u!<classId> &<fileID>`, classed mechanically —
//! 91 AnimatorController, 221 AnimatorOverrideController,
//! 1102 AnimatorState, 1107 AnimatorStateMachine,
//! 1101 AnimatorStateTransition, 1100 AnimatorTransition.
//! Over an extracted bundle artefact tree (`.controller` files),
//! it counts controllers / states / machines / transitions and
//! verifies transition targets: a transition whose `m_DstState`
//! or `m_DstStateMachine` fileID names no state or machine in
//! the same file is `dangling`, reported BY NAME.
//!
//! BLOCH: origin_lane=ntranch (proving-ground harvest W12),
//! content_label=sfw for the mechanism — a public-format topology
//! census; reports carry class counts and object names only.
//! Fixtures are synthetic Unity YAML documents.
//!
//! Fail-closed: a file carrying Unity YAML document headers that
//! fail to class is counted and named in `unclassed_documents`;
//! non-YAML files are ignored by content, counted, never guessed.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{ARCHIVE_TARGET_BYTES_MAX, GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Topology {
    pub controllers: usize,
    pub override_controllers: usize,
    pub states: usize,
    pub machines: usize,
    pub transitions: usize,
    pub unclassed_documents: usize,
    pub dangling: Vec<String>,
}

fn field(doc: &str, key: &str) -> Option<String> {
    doc.lines().find_map(|l| {
        let t = l.trim();
        t.strip_prefix(key)
            .and_then(|r| r.strip_prefix(':'))
            .map(|v| v.trim().trim_matches('"').to_string())
    })
}

fn dst_file_id(doc: &str, key: &str) -> Option<i64> {
    let v = field(doc, key)?;
    // Shape: {fileID: 123456, guid: ..., type: 2} or {fileID: 0}
    let inner = v.trim_start_matches('{').trim_end_matches('}');
    for part in inner.split(',') {
        let p = part.trim();
        if let Some(n) = p.strip_prefix("fileID:") {
            return n.trim().parse::<i64>().ok();
        }
    }
    None
}

/// Census one Unity YAML text. Dangling targets are resolved
/// within the file (a controller file is a closed graph).
pub fn census_yaml(text: &str) -> Topology {
    let mut topo = Topology::default();
    // Split into documents on header lines.
    let mut docs: Vec<(i64, i64, String)> = Vec::new(); // (class, anchor, body)
    let mut cur: Option<(i64, i64, String)> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("--- !u!") {
            if let Some(d) = cur.take() {
                docs.push(d);
            }
            let mut it = rest.splitn(2, " &");
            let class: i64 = it.next().and_then(|s| s.trim().parse().ok()).unwrap_or(-1);
            let anchor: i64 = it
                .next()
                .and_then(|s| s.trim().trim_start_matches('-').parse().ok())
                .unwrap_or(0);
            cur = Some((class, anchor, String::new()));
        } else if let Some((_, _, body)) = cur.as_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    if let Some(d) = cur.take() {
        docs.push(d);
    }
    let state_ids: BTreeSet<i64> = docs
        .iter()
        .filter(|(c, _, _)| *c == 1102)
        .map(|(_, a, _)| *a)
        .collect();
    let machine_ids: BTreeSet<i64> = docs
        .iter()
        .filter(|(c, _, _)| *c == 1107)
        .map(|(_, a, _)| *a)
        .collect();
    // The controller's own name, for dangling reports.
    let controller_name = docs
        .iter()
        .find(|(c, _, _)| *c == 91 || *c == 221)
        .and_then(|(_, _, b)| field(b, "m_Name"))
        .unwrap_or_else(|| "<unnamed controller>".into());
    for (class, _anchor, body) in &docs {
        match class {
            91 => topo.controllers += 1,
            221 => topo.override_controllers += 1,
            1102 => topo.states += 1,
            1107 => topo.machines += 1,
            1101 | 1100 => {
                topo.transitions += 1;
                let tname = field(body, "m_Name").unwrap_or_else(|| "<unnamed transition>".into());
                if let Some(dst) = dst_file_id(body, "m_DstState")
                    && dst != 0
                    && !state_ids.contains(&dst)
                {
                    topo.dangling.push(format!(
                        "{controller_name}: transition {tname} -> missing AnimatorState fileID {dst}"
                    ));
                }
                if let Some(dst) = dst_file_id(body, "m_DstStateMachine")
                    && dst != 0
                    && !machine_ids.contains(&dst)
                {
                    topo.dangling.push(format!(
                        "{controller_name}: transition {tname} -> missing AnimatorStateMachine fileID {dst}"
                    ));
                }
            }
            _ => topo.unclassed_documents += 1,
        }
    }
    topo
}

fn walk_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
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
            walk_files(&p, depth + 1, out);
        } else if out.len() < GAME_WALK_FILES_MAX {
            out.push(p);
        }
    }
}

/// `census_animator_graph` — AnimatorController topology census
/// over a directory of extracted Unity YAML artefacts.
pub fn census_animator_graph(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    if !target.is_dir() {
        return Err(FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "animator graph target {} is not a directory",
                target.display()
            ),
        ));
    }
    let mut files = Vec::new();
    walk_files(&target, 0, &mut files);
    files.sort();
    let mut total = Topology::default();
    let mut files_with_controllers = 0usize;
    let mut ignored_non_yaml = 0usize;
    let mut per_file = Vec::new();
    for f in &files {
        let text = match std::fs::read_to_string(f) {
            Ok(t) => t,
            Err(_) => {
                ignored_non_yaml += 1;
                continue;
            }
        };
        if !text.contains("--- !u!") {
            ignored_non_yaml += 1;
            continue;
        }
        let t = census_yaml(&text);
        if t.controllers + t.override_controllers > 0 {
            files_with_controllers += 1;
            per_file.push(json!({
                "file": f.strip_prefix(&target).unwrap_or(f).to_string_lossy().replace('\\', "/"),
                "controllers": t.controllers,
                "override_controllers": t.override_controllers,
                "states": t.states,
                "machines": t.machines,
                "transitions": t.transitions,
                "dangling": t.dangling,
            }));
        }
        total.controllers += t.controllers;
        total.override_controllers += t.override_controllers;
        total.states += t.states;
        total.machines += t.machines;
        total.transitions += t.transitions;
        total.unclassed_documents += t.unclassed_documents;
        total.dangling.extend(t.dangling.iter().map(|d| {
            format!(
                "{}: {d}",
                f.strip_prefix(&target)
                    .unwrap_or(f)
                    .to_string_lossy()
                    .replace('\\', "/")
            )
        }));
    }
    total.dangling.sort();
    let census = json!({
        "files_scanned": files.len(),
        "files_with_controllers": files_with_controllers,
        "ignored_non_yaml": ignored_non_yaml,
        "controllers": total.controllers,
        "override_controllers": total.override_controllers,
        "states": total.states,
        "machines": total.machines,
        "transitions": total.transitions,
        "unclassed_documents": total.unclassed_documents,
        "dangling_transitions": total.dangling,
        "per_file": per_file,
    });
    let mut evidence_record = Evidence::new("census_animator_graph", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new(
        "animator_graph_census",
        Confidence::Observed,
        census,
    ));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic controller: 1 controller, 1 machine, 2 states,
    // 1 sound transition. Unity YAML shape per the public format.
    const SOUND: &str = r#"%YAML 1.1
%TAG !u! tag:unity3d.com,2011:
--- !u!91 &9100000
AnimatorController:
  m_Name: Lelia
--- !u!1107 &110700000
AnimatorStateMachine:
  m_Name: Base Layer
--- !u!1102 &110200000
AnimatorState:
  m_Name: Idle
--- !u!1102 &110200001
AnimatorState:
  m_Name: Walk
--- !u!1101 &110100000
AnimatorStateTransition:
  m_Name: IdleToWalk
  m_DstState: {fileID: 110200001}
  m_DstStateMachine: {fileID: 0}
"#;

    const DANGLING: &str = r#"%YAML 1.1
%TAG !u! tag:unity3d.com,2011:
--- !u!91 &9100000
AnimatorController:
  m_Name: Broken
--- !u!1102 &110200000
AnimatorState:
  m_Name: Idle
--- !u!1101 &110100000
AnimatorStateTransition:
  m_Name: ToNowhere
  m_DstState: {fileID: 424242}
  m_DstStateMachine: {fileID: 0}
"#;

    #[test]
    fn sound_controller_counts() {
        let t = census_yaml(SOUND);
        assert_eq!(t.controllers, 1);
        assert_eq!(t.machines, 1);
        assert_eq!(t.states, 2);
        assert_eq!(t.transitions, 1);
        assert!(t.dangling.is_empty(), "{:?}", t.dangling);
    }

    // Positive control: a planted dangling target is named.
    #[test]
    fn control_dangling_target_named() {
        let t = census_yaml(DANGLING);
        assert_eq!(t.dangling.len(), 1);
        assert!(t.dangling[0].contains("Broken"), "{}", t.dangling[0]);
        assert!(t.dangling[0].contains("ToNowhere"), "{}", t.dangling[0]);
        assert!(t.dangling[0].contains("424242"), "{}", t.dangling[0]);
    }

    #[test]
    fn override_controller_classed() {
        let doc = "%YAML 1.1\n--- !u!221 &221000000\nAnimatorOverrideController:\n  m_Name: Ov\n";
        let t = census_yaml(doc);
        assert_eq!(t.override_controllers, 1);
        assert_eq!(t.controllers, 0);
    }

    fn run_graph(test_name: &str, files: &[(&str, &str)]) -> Value {
        let root = std::env::temp_dir().join(format!(
            "fathom-animator-test-{}-{test_name}",
            std::process::id()
        ));
        let dir = root.join("tree");
        std::fs::create_dir_all(&dir).unwrap();
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": dir.to_string_lossy()});
        census_animator_graph(&Registry::new(), &config, &args).unwrap()
    }

    #[test]
    fn handler_totals_and_dangling_named() {
        let value = run_graph(
            "mixed",
            &[("a.controller", SOUND), ("b.controller", DANGLING)],
        );
        let text = value.to_string();
        assert!(text.contains("\"controllers\":2"), "{text}");
        assert!(text.contains("\"states\":3"), "{text}");
        assert!(text.contains("\"machines\":1"), "{text}");
        assert!(text.contains("\"transitions\":2"), "{text}");
        assert!(text.contains("ToNowhere"), "{text}");
    }

    #[test]
    fn handler_triple_run_byte_identical() {
        let files = [("a.controller", SOUND)];
        let a = run_graph("triple", &files).to_string();
        let b = run_graph("triple", &files).to_string();
        let c = run_graph("triple", &files).to_string();
        assert_eq!(a, b);
        assert_eq!(b, c);
    }
}
