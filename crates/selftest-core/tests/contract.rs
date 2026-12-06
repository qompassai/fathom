//! Contract tests for selftest-core, including the planted controls.
//! A clean result here is meaningful only because the broken-producer
//! tests below must FAIL validation in the same run (verifier clause).

use selftest_core::*;

fn good_self_test() -> SelfTest {
    serde_json::from_str(
        r#"{
          "format": "self-test/1",
          "title": "t",
          "producer": "test",
          "player": {"start": [0.0, 0.0], "end": [3.0, 4.0], "distance": 5.0},
          "actions": [{"id": "interact", "performed": true}],
          "hud": {"drawn": true, "elements": ["health-bar"]},
          "checks": [
            {"id": "move-east", "kind": "movement", "mechanic_id": "walk",
             "result": "pass", "detail": "moved", "measured": {}}
          ]
        }"#,
    )
    .unwrap()
}

fn mechanics(check: Option<&str>, evidence: &str) -> Mechanics {
    Mechanics {
        format: MECHANICS_FORMAT.into(),
        title: "t".into(),
        mechanics: vec![Mechanic {
            id: "walk".into(),
            name: "Walk".into(),
            kind: "movement".into(),
            description: "move".into(),
            evidence: evidence.into(),
            self_test_check: check.map(|s| s.into()),
        }],
    }
}

#[test]
fn good_report_discharges() {
    let r = validate(
        &mechanics(Some("move-east"), "self-test"),
        &good_self_test(),
    );
    assert!(r.complete, "{}", render_text(&r));
    assert_eq!(r.mechanics[0].outcome, Outcome::Discharged);
}

#[test]
fn planted_broken_movement_trips() {
    // PLANTED CONTROL: movement disabled — distance 0, check fails.
    let mut st = good_self_test();
    st.player.end = [0.0, 0.0];
    st.player.distance = 0.0;
    st.checks[0].result = "fail".into();
    let r = validate(&mechanics(Some("move-east"), "self-test"), &st);
    assert!(!r.complete);
    assert_eq!(r.mechanics[0].outcome, Outcome::Failed);
    assert_eq!(
        r.protocol
            .iter()
            .find(|i| i.id == OBLIGATION_MOVEMENT)
            .unwrap()
            .outcome,
        Outcome::Failed
    );
}

#[test]
fn lying_producer_is_caught_by_evidence() {
    // Producer claims pass but never moved: validator recomputes.
    let mut st = good_self_test();
    st.player.end = [0.0, 0.0];
    st.player.distance = 0.0;
    // check still claims "pass"
    let r = validate(&mechanics(Some("move-east"), "self-test"), &st);
    assert_eq!(r.mechanics[0].outcome, Outcome::Failed);
}

#[test]
fn unmeasured_mechanic_stays_open() {
    // Gate (c): declared, no check named -> OPEN, never satisfied.
    let r = validate(&mechanics(None, "none"), &good_self_test());
    assert_eq!(r.mechanics[0].outcome, Outcome::Open);
    assert!(!r.complete);
}

#[test]
fn absent_check_stays_open() {
    let r = validate(
        &mechanics(Some("no-such-check"), "self-test"),
        &good_self_test(),
    );
    assert_eq!(r.mechanics[0].outcome, Outcome::Open);
}

#[test]
fn distance_inconsistent_report_is_refused() {
    let bad = r#"{"format":"self-test/1","title":"t","producer":"x",
      "player":{"start":[0.0,0.0],"end":[0.0,0.0],"distance":9.0},
      "actions":[],"hud":{"drawn":false,"elements":[]},"checks":[]}"#;
    assert!(parse_self_test(bad).is_err());
}

#[test]
fn wrong_format_version_is_refused() {
    let bad = r#"{"format":"self-test/99","title":"t","producer":"x",
      "player":{"start":[0.0,0.0],"end":[0.0,0.0],"distance":0.0},
      "actions":[],"hud":{"drawn":false,"elements":[]},"checks":[]}"#;
    assert!(matches!(
        parse_self_test(bad),
        Err(ContractError::WrongFormat { .. })
    ));
}
