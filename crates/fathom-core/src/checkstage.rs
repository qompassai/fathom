//! The Check stage's declared-vs-measured surface (craft-anything
//! adoption item 3, plan rows 6 + 8): the fathom-side checker that
//! joins item 4's mechanics-declaration contract to the §4.1
//! behaviour ledger landed in [`crate::behaviour`].
//!
//! Two inputs, both consumed — never rebuilt — from the landed
//! `selftest-core` crate (item 4, crate-of-record
//! `~/selftest-core-20261205/crate-of-record/`, commit `3614aa95`;
//! vendored into this tree byte-identically under
//! `crates/selftest-core/`, the canon-core bundling pattern):
//!
//! - `mechanics.json` (`mechanics/1`): the builder's declared
//!   mechanics. Each declared mechanic is an obligation of this
//!   stage: discharged by measurement, failed by measurement, or
//!   OPEN with its reason. An OPEN mechanic blocks "checked"
//!   exactly as an open ledger obligation does — fail-closed.
//! - `self-test.json` (`self-test/1`): one check input beside
//!   fixture runs. It can discharge named obligations; it does
//!   not replace fixture evidence.
//!
//! Verdicts are recomputed from the self-test's raw evidence
//! blocks (player / actions / hud), never from the producer's
//! per-check claims alone: `selftest-core`'s validator
//! cross-checks every protocol claim against the raw blocks, and
//! [`self_test_observed`] derives the ledger-facing observed
//! facts from the raw blocks only, so a build whose self-report
//! claims success while its raw fixture evidence diverges
//! discharges nothing here.
//!
//! Outcomes are itemized per mechanic — DISCHARGED / FAILED /
//! OPEN — in the `selftest-report/1` shape. No likeness scalar,
//! ratio, or percentage is computed anywhere in this module.
//!
//! This module is pure: it parses, joins, and evaluates records.
//! It spawns nothing, runs nothing, and writes nothing — the
//! §4.1 verification posture, applied to declaration records.

use serde_json::{Value, json};

use crate::error::{ErrorCode, FathomError};
use crate::limits::{BEHAVIOUR_BYTES_MAX, BEHAVIOUR_OBLIGATIONS_MAX};

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

/// Evaluate one mechanics declaration against one self-test
/// artefact (or against no artefact, in which case every
/// declared mechanic stands OPEN with that reason).
///
/// Returns the `selftest-report/1` report as a JSON value: the
/// three protocol obligations itemized, one item per declared
/// mechanic, and `complete` true only when every item is
/// DISCHARGED. Refuses (never evaluates) a malformed,
/// wrong-format, or internally inconsistent input — including a
/// self-test whose claimed distance disagrees with its start/end
/// points, which `selftest-core`'s parser rejects outright.
pub fn evaluate_mechanics(
    mechanics_text: &str,
    self_test_text: Option<&str>,
) -> Result<Value, FathomError> {
    if mechanics_text.len() > BEHAVIOUR_BYTES_MAX {
        return Err(invalid(format!(
            "mechanics declaration exceeds BEHAVIOUR_BYTES_MAX ({BEHAVIOUR_BYTES_MAX}) bytes"
        )));
    }
    let mechanics = selftest_core::parse_mechanics(mechanics_text)
        .map_err(|e| invalid(format!("mechanics declaration refused: {e}")))?;
    if mechanics.mechanics.len() > BEHAVIOUR_OBLIGATIONS_MAX {
        return Err(invalid(format!(
            "mechanics declaration carries {} mechanics, over BEHAVIOUR_OBLIGATIONS_MAX ({BEHAVIOUR_OBLIGATIONS_MAX})",
            mechanics.mechanics.len()
        )));
    }
    let Some(self_test_text) = self_test_text else {
        // No measurement presented: every declared mechanic is
        // an unexplained-by-evidence OPEN obligation. Legal
        // record, fail-closed gate — the §4.1 posture.
        let items: Vec<Value> = mechanics
            .mechanics
            .iter()
            .map(|m| {
                json!({
                    "id": m.id,
                    "outcome": "open",
                    "reason": "no self-test evidence presented; mechanic unmeasured",
                })
            })
            .collect();
        return Ok(json!({
            "format": selftest_core::REPORT_FORMAT,
            "title": mechanics.title,
            "protocol": [],
            "mechanics": items,
            "complete": false,
        }));
    };
    if self_test_text.len() > BEHAVIOUR_BYTES_MAX {
        return Err(invalid(format!(
            "self-test artefact exceeds BEHAVIOUR_BYTES_MAX ({BEHAVIOUR_BYTES_MAX}) bytes"
        )));
    }
    let self_test = selftest_core::parse_self_test(self_test_text)
        .map_err(|e| invalid(format!("self-test artefact refused: {e}")))?;
    if self_test.title != mechanics.title {
        return Err(invalid(format!(
            "self-test title '{}' does not match mechanics declaration title '{}'",
            self_test.title, mechanics.title
        )));
    }
    let report = selftest_core::validate(&mechanics, &self_test);
    serde_json::to_value(&report).map_err(|e| invalid(format!("report encoding failed: {e}")))
}

/// The ledger-facing observed facts of one self-test artefact,
/// derived **only** from its raw evidence blocks (player
/// start/end/distance, performed actions, drawn HUD) — never
/// from the producer's per-check `result` claims.
///
/// A behaviour-ledger obligation whose claim states these facts
/// (e.g. `{"player_distance": 5.0, "hud_drawn": true}`) is
/// discharged by a fixture discharge carrying this value as its
/// `observed`, under the ledger's exact comparison rule. A
/// producer that claims "pass" in its checks while its raw
/// blocks show no movement yields `player_distance: 0.0` here,
/// and the ledger comparison fails the obligation — the
/// self-report trap cannot discharge.
pub fn self_test_observed(self_test_text: &str) -> Result<Value, FathomError> {
    if self_test_text.len() > BEHAVIOUR_BYTES_MAX {
        return Err(invalid(format!(
            "self-test artefact exceeds BEHAVIOUR_BYTES_MAX ({BEHAVIOUR_BYTES_MAX}) bytes"
        )));
    }
    let self_test = selftest_core::parse_self_test(self_test_text)
        .map_err(|e| invalid(format!("self-test artefact refused: {e}")))?;
    let mut actions: Vec<&str> = self_test
        .actions
        .iter()
        .filter(|a| a.performed)
        .map(|a| a.id.as_str())
        .collect();
    actions.sort_unstable();
    Ok(json!({
        "actions_performed": actions,
        "hud_drawn": self_test.hud.drawn,
        "hud_elements": self_test.hud.elements,
        "player_distance": self_test.player.distance,
        "player_end": self_test.player.end,
        "player_start": self_test.player.start,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MECHANICS: &str = r#"{
        "format": "mechanics/1",
        "title": "fixture-game",
        "mechanics": [
            {"id": "walk", "name": "Walk", "kind": "movement",
             "description": "player moves", "evidence": "self-test",
             "self_test_check": "move-east"},
            {"id": "interact", "name": "Interact", "kind": "action",
             "description": "player acts", "evidence": "self-test",
             "self_test_check": "do-interact"},
            {"id": "wall-run", "name": "Wall run", "kind": "movement",
             "description": "declared, never measured", "evidence": "none",
             "self_test_check": null}
        ]
    }"#;

    const SELF_TEST_GOOD: &str = r#"{
        "format": "self-test/1",
        "title": "fixture-game",
        "producer": "fixture-game 0.1.0",
        "player": {"start": [0.0, 0.0], "end": [3.0, 4.0], "distance": 5.0},
        "actions": [{"id": "interact", "performed": true}],
        "hud": {"drawn": true, "elements": ["health-bar", "minimap"]},
        "checks": [
            {"id": "move-east", "kind": "movement", "mechanic_id": "walk",
             "result": "pass", "detail": "moved", "measured": {}},
            {"id": "do-interact", "kind": "action", "mechanic_id": "interact",
             "result": "pass", "detail": "acted", "measured": {}}
        ]
    }"#;

    /// PLANTED CONTROL (doctored build): movement disabled — the
    /// player never leaves start and the movement check reports
    /// fail. The `walk` obligation must FAIL while the faithful
    /// build (below) DISCHARGES it. Both directions, same session.
    const SELF_TEST_BROKEN_MOVEMENT: &str = r#"{
        "format": "self-test/1",
        "title": "fixture-game",
        "producer": "fixture-game 0.1.0 --broken-movement",
        "player": {"start": [0.0, 0.0], "end": [0.0, 0.0], "distance": 0.0},
        "actions": [{"id": "interact", "performed": true}],
        "hud": {"drawn": true, "elements": ["health-bar", "minimap"]},
        "checks": [
            {"id": "move-east", "kind": "movement", "mechanic_id": "walk",
             "result": "fail", "detail": "movement disabled: player never left start",
             "measured": {}},
            {"id": "do-interact", "kind": "action", "mechanic_id": "interact",
             "result": "pass", "detail": "acted", "measured": {}}
        ]
    }"#;

    /// SELF-REPORT TRAP CONTROL: every check claims "pass", but
    /// the raw evidence blocks show the player never moved. The
    /// claim must not discharge: recomputation from raw evidence
    /// fails `walk` / `player-moves`, and the ledger-facing
    /// observed facts state the true distance, 0.0.
    const SELF_TEST_LYING: &str = r#"{
        "format": "self-test/1",
        "title": "fixture-game",
        "producer": "fixture-game 0.1.0 --lying",
        "player": {"start": [0.0, 0.0], "end": [0.0, 0.0], "distance": 0.0},
        "actions": [{"id": "interact", "performed": true}],
        "hud": {"drawn": true, "elements": ["health-bar", "minimap"]},
        "checks": [
            {"id": "move-east", "kind": "movement", "mechanic_id": "walk",
             "result": "pass", "detail": "claims movement that never happened",
             "measured": {}},
            {"id": "do-interact", "kind": "action", "mechanic_id": "interact",
             "result": "pass", "detail": "acted", "measured": {}}
        ]
    }"#;

    fn mechanic(report: &Value, id: &str) -> (String, String) {
        let item = report["mechanics"]
            .as_array()
            .expect("mechanics items")
            .iter()
            .find(|i| i["id"] == id)
            .unwrap_or_else(|| panic!("no mechanic item '{id}'"));
        (
            item["outcome"].as_str().unwrap().to_string(),
            item["reason"].as_str().unwrap().to_string(),
        )
    }

    #[test]
    fn faithful_build_discharges_measured_mechanics() {
        let report = evaluate_mechanics(MECHANICS, Some(SELF_TEST_GOOD)).unwrap();
        assert_eq!(report["format"], "selftest-report/1");
        assert_eq!(mechanic(&report, "walk").0, "discharged");
        assert_eq!(mechanic(&report, "interact").0, "discharged");
        // The unmeasured declaration stays OPEN and blocks
        // completeness — fail-closed, never silently satisfied.
        assert_eq!(mechanic(&report, "wall-run").0, "open");
        assert_eq!(report["complete"], false);
    }

    #[test]
    fn planted_broken_movement_fails_walk() {
        let report = evaluate_mechanics(MECHANICS, Some(SELF_TEST_BROKEN_MOVEMENT)).unwrap();
        assert_eq!(mechanic(&report, "walk").0, "failed");
        assert_eq!(mechanic(&report, "interact").0, "discharged");
        assert_eq!(report["complete"], false);
    }

    #[test]
    fn self_report_trap_does_not_discharge() {
        let report = evaluate_mechanics(MECHANICS, Some(SELF_TEST_LYING)).unwrap();
        assert_eq!(mechanic(&report, "walk").0, "failed");
        let observed = self_test_observed(SELF_TEST_LYING).unwrap();
        assert_eq!(observed["player_distance"], 0.0);
        // And the faithful build's observed facts state the
        // movement the ledger claim requires.
        let observed = self_test_observed(SELF_TEST_GOOD).unwrap();
        assert_eq!(observed["player_distance"], 5.0);
        assert_eq!(observed["hud_drawn"], true);
        assert_eq!(observed["actions_performed"], json!(["interact"]));
    }

    #[test]
    fn no_self_test_leaves_every_mechanic_open() {
        let report = evaluate_mechanics(MECHANICS, None).unwrap();
        for id in ["walk", "interact", "wall-run"] {
            assert_eq!(mechanic(&report, id).0, "open", "{id}");
        }
        assert_eq!(report["complete"], false);
    }

    #[test]
    fn inconsistent_self_test_is_refused_not_evaluated() {
        // Claimed distance 9.0 from a 3-4-5 move: the producer
        // claims movement it did not make; parse refuses.
        let bad = SELF_TEST_GOOD.replace("\"distance\": 5.0", "\"distance\": 9.0");
        assert!(evaluate_mechanics(MECHANICS, Some(&bad)).is_err());
        assert!(self_test_observed(&bad).is_err());
    }

    #[test]
    fn wrong_format_and_title_mismatch_are_refused() {
        let bad = MECHANICS.replace("mechanics/1", "mechanics/2");
        assert!(evaluate_mechanics(&bad, Some(SELF_TEST_GOOD)).is_err());
        let other = SELF_TEST_GOOD.replace("fixture-game", "other-game");
        assert!(evaluate_mechanics(MECHANICS, Some(&other)).is_err());
    }
}
