//! fixture-game — the reference self-test producer harness.
//!
//! A minimal stand-in game that implements the protocol end: when run
//! with `--self-test` it plays itself in miniature — the player moves,
//! performs an action, the HUD is drawn — and writes a `self-test/1`
//! report. `--write-mechanics <path>` also writes the builder-side
//! `mechanics/1` declaration this fixture ships with.
//!
//! PLANTED CONTROL: `--broken-movement` disables movement (the player
//! never leaves the start position). The emitted report then carries
//! distance 0 and a failing movement check, which the validator must
//! flag. This is the gate's positive control, not a bug.
//!
//! Usage:
//!   fixture-game --self-test [--out self-test.json]
//!                [--broken-movement] [--write-mechanics mechanics.json]

use selftest_core::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::process::ExitCode;

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.iter().any(|a| a == "--self-test") {
        eprintln!("fixture-game: run with --self-test to emit a self-test report");
        return ExitCode::from(2);
    }
    let broken = args.iter().any(|a| a == "--broken-movement");

    // --- the "game" plays itself -------------------------------------
    let start: [f64; 2] = [0.0, 0.0];
    let end: [f64; 2] = if broken { [0.0, 0.0] } else { [3.0, 4.0] };
    let dx = end[0] - start[0];
    let dy = end[1] - start[1];
    let distance = (dx * dx + dy * dy).sqrt();
    let moved = distance > 0.0;

    let mut measured = BTreeMap::new();
    measured.insert("distance".to_string(), json!(distance));

    let report = SelfTest {
        format: SELF_TEST_FORMAT.into(),
        title: "fixture-game".into(),
        producer: "fixture-game 0.1.0 (selftest-core reference producer)".into(),
        player: PlayerEvidence {
            start,
            end,
            distance,
        },
        actions: vec![ActionEvidence {
            id: "interact".into(),
            performed: true,
        }],
        hud: HudEvidence {
            drawn: true,
            elements: vec!["health-bar".into(), "minimap".into()],
        },
        checks: vec![
            Check {
                id: "move-east".into(),
                kind: "movement".into(),
                mechanic_id: Some("walk".into()),
                result: if moved { "pass" } else { "fail" }.into(),
                detail: if moved {
                    "player moved from start to end".into()
                } else {
                    "movement disabled: player never left start".into()
                },
                measured,
            },
            Check {
                id: "use-interact".into(),
                kind: "action".into(),
                mechanic_id: Some("interact".into()),
                result: "pass".into(),
                detail: "interact action performed".into(),
                measured: BTreeMap::new(),
            },
            Check {
                id: "hud-frame".into(),
                kind: "hud".into(),
                mechanic_id: Some("hud".into()),
                result: "pass".into(),
                detail: "HUD drawn for one frame".into(),
                measured: BTreeMap::new(),
            },
        ],
    };

    if let Some(path) = arg(&args, "--write-mechanics") {
        // The builder-side declaration. "wall-run" is deliberately
        // declared with NO self-test check: the validator must leave
        // it OPEN (gate c) even when everything else discharges.
        let mechanics = Mechanics {
            format: MECHANICS_FORMAT.into(),
            title: "fixture-game".into(),
            mechanics: vec![
                Mechanic {
                    id: "walk".into(),
                    name: "Walk".into(),
                    kind: "movement".into(),
                    description: "Player can move on the ground plane.".into(),
                    evidence: "self-test".into(),
                    self_test_check: Some("move-east".into()),
                },
                Mechanic {
                    id: "interact".into(),
                    name: "Interact".into(),
                    kind: "action".into(),
                    description: "Player can interact with the nearest object.".into(),
                    evidence: "self-test".into(),
                    self_test_check: Some("use-interact".into()),
                },
                Mechanic {
                    id: "hud".into(),
                    name: "HUD".into(),
                    kind: "hud".into(),
                    description: "HUD is drawn during play.".into(),
                    evidence: "self-test".into(),
                    self_test_check: Some("hud-frame".into()),
                },
                Mechanic {
                    id: "wall-run".into(),
                    name: "Wall-run".into(),
                    kind: "movement".into(),
                    description: "Declared but not yet implemented or measured.".into(),
                    evidence: "none".into(),
                    self_test_check: None,
                },
            ],
        };
        let text = serde_json::to_string_pretty(&mechanics).expect("serializes");
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("cannot write {path}: {e}");
            return ExitCode::from(2);
        }
    }

    let out = arg(&args, "--out").unwrap_or_else(|| "self-test.json".into());
    let text = serde_json::to_string_pretty(&report).expect("serializes");
    match std::fs::write(&out, text) {
        Ok(()) => {
            println!(
                "fixture-game: wrote {out} (movement {})",
                if moved {
                    "ok"
                } else {
                    "BROKEN (planted control)"
                }
            );
            ExitCode::from(0)
        }
        Err(e) => {
            eprintln!("cannot write {out}: {e}");
            ExitCode::from(2)
        }
    }
}
