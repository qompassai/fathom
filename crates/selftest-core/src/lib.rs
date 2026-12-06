//! selftest-core — the game self-test protocol + mechanics-declaration
//! contract (craft-anything adoption item 4, 2026-12-05).
//!
//! Two versioned file formats:
//! - `mechanics/1` (`mechanics.json`): the builder declares the game's
//!   mechanics. A mechanic is *measured* only when it names a
//!   `self_test_check` id that a self-test report can discharge.
//! - `self-test/1` (`self-test.json`): the built game, run with
//!   `--self-test`, reports what it actually did: the player moved,
//!   the player acted, the HUD was drawn.
//!
//! The validator joins the two. Per-mechanic outcomes are itemized
//! (`Discharged` / `Failed` / `Open`) — never a likeness scalar, never
//! a percentage. A declared mechanic with no measurement stays `Open`
//! mechanically; nothing is silently satisfied.
//!
//! This crate is mechanism only: no game content, no engine
//! dependency. torogao and lumen each bundle it independently.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

pub const MECHANICS_FORMAT: &str = "mechanics/1";
pub const SELF_TEST_FORMAT: &str = "self-test/1";
pub const REPORT_FORMAT: &str = "selftest-report/1";

/// The three protocol obligations every `--self-test` run must evidence
/// (plan row 7: player moves, acts, HUD drawn).
pub const OBLIGATION_MOVEMENT: &str = "player-moves";
pub const OBLIGATION_ACTION: &str = "player-acts";
pub const OBLIGATION_HUD: &str = "hud-drawn";

// ---------------------------------------------------------------- mechanics

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Mechanics {
    /// Format version string; must equal [`MECHANICS_FORMAT`].
    pub format: String,
    /// Title the declaration belongs to (producer-chosen identifier).
    pub title: String,
    pub mechanics: Vec<Mechanic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Mechanic {
    /// Stable mechanic id, referenced by self-test checks.
    pub id: String,
    pub name: String,
    /// movement | action | hud | system | other (free-form, recorded as-is)
    pub kind: String,
    pub description: String,
    /// How this mechanic is evidenced: "self-test" | "fixture" |
    /// "manual" | "none". Only "self-test" can be discharged by a
    /// self-test report, and only with a `self_test_check`.
    pub evidence: String,
    /// Id of the check in `self-test.json` that measures this
    /// mechanic, or null when unmeasured.
    #[serde(default)]
    pub self_test_check: Option<String>,
}

// ---------------------------------------------------------------- self-test

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SelfTest {
    /// Format version string; must equal [`SELF_TEST_FORMAT`].
    pub format: String,
    pub title: String,
    /// Producer identity (binary name + version, producer-chosen).
    pub producer: String,
    pub player: PlayerEvidence,
    pub actions: Vec<ActionEvidence>,
    pub hud: HudEvidence,
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlayerEvidence {
    pub start: [f64; 2],
    pub end: [f64; 2],
    /// Distance actually travelled during the self-test, in the
    /// game's own units. The validator recomputes it from start/end
    /// and refuses a report whose claimed distance disagrees.
    pub distance: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActionEvidence {
    pub id: String,
    pub performed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HudEvidence {
    pub drawn: bool,
    pub elements: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Check {
    pub id: String,
    /// movement | action | hud | mechanic
    pub kind: String,
    /// Mechanic id this check measures, when kind == "mechanic" or
    /// when the check is bound to a declared mechanic.
    #[serde(default)]
    pub mechanic_id: Option<String>,
    /// "pass" | "fail" — the producer's own claim. The validator
    /// cross-checks protocol-kind claims against the raw evidence
    /// blocks; a claim the evidence contradicts is Failed.
    pub result: String,
    pub detail: String,
    #[serde(default)]
    pub measured: BTreeMap<String, serde_json::Value>,
}

// ------------------------------------------------------------------- errors

#[derive(Debug)]
pub enum ContractError {
    Parse(String),
    WrongFormat { expected: String, found: String },
    Inconsistent(String),
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContractError::Parse(m) => write!(f, "parse error: {m}"),
            ContractError::WrongFormat { expected, found } => {
                write!(f, "wrong format: expected {expected}, found {found}")
            }
            ContractError::Inconsistent(m) => write!(f, "inconsistent report: {m}"),
        }
    }
}
impl std::error::Error for ContractError {}

pub fn parse_mechanics(text: &str) -> Result<Mechanics, ContractError> {
    let m: Mechanics =
        serde_json::from_str(text).map_err(|e| ContractError::Parse(e.to_string()))?;
    if m.format != MECHANICS_FORMAT {
        return Err(ContractError::WrongFormat {
            expected: MECHANICS_FORMAT.into(),
            found: m.format.clone(),
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    for mech in &m.mechanics {
        if !seen.insert(mech.id.as_str()) {
            return Err(ContractError::Inconsistent(format!(
                "duplicate mechanic id {:?}",
                mech.id
            )));
        }
    }
    Ok(m)
}

pub fn parse_self_test(text: &str) -> Result<SelfTest, ContractError> {
    let s: SelfTest =
        serde_json::from_str(text).map_err(|e| ContractError::Parse(e.to_string()))?;
    if s.format != SELF_TEST_FORMAT {
        return Err(ContractError::WrongFormat {
            expected: SELF_TEST_FORMAT.into(),
            found: s.format.clone(),
        });
    }
    // The claimed distance must agree with the endpoints: a producer
    // cannot claim movement it did not make.
    let dx = s.player.end[0] - s.player.start[0];
    let dy = s.player.end[1] - s.player.start[1];
    let actual = (dx * dx + dy * dy).sqrt();
    if (actual - s.player.distance).abs() > 1e-6 {
        return Err(ContractError::Inconsistent(format!(
            "player.distance {} disagrees with start/end distance {}",
            s.player.distance, actual
        )));
    }
    Ok(s)
}

// ------------------------------------------------------------------- report

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Discharged,
    Failed,
    Open,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Discharged => write!(f, "DISCHARGED"),
            Outcome::Failed => write!(f, "FAILED"),
            Outcome::Open => write!(f, "OPEN"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ItemOutcome {
    pub id: String,
    pub outcome: Outcome,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Report {
    pub format: String,
    pub title: String,
    /// The three protocol obligations, itemized.
    pub protocol: Vec<ItemOutcome>,
    /// One item per declared mechanic, itemized. Empty when no
    /// mechanics declaration was supplied.
    pub mechanics: Vec<ItemOutcome>,
    /// True only when every protocol obligation is Discharged and
    /// every declared mechanic is Discharged.
    pub complete: bool,
}

fn check_by_id<'a>(s: &'a SelfTest, id: &str) -> Option<&'a Check> {
    s.checks.iter().find(|c| c.id == id)
}

/// Evaluate the protocol obligations from raw evidence, cross-checking
/// producer claims. A "pass" claim the evidence contradicts is Failed.
fn protocol_outcomes(s: &SelfTest) -> Vec<ItemOutcome> {
    let mut out = Vec::new();

    // Movement: distance actually travelled must be > 0, and if a
    // movement-kind check exists its claim must agree.
    let moved = s.player.distance > 0.0;
    let move_claim_bad = s
        .checks
        .iter()
        .filter(|c| c.kind == "movement")
        .any(|c| (c.result == "pass") != moved);
    out.push(ItemOutcome {
        id: OBLIGATION_MOVEMENT.into(),
        outcome: if moved && !move_claim_bad {
            Outcome::Discharged
        } else {
            Outcome::Failed
        },
        reason: if move_claim_bad {
            "movement check claim contradicts measured distance".into()
        } else if moved {
            format!("player travelled distance {}", s.player.distance)
        } else {
            "player did not move (distance 0)".into()
        },
    });

    // Action: at least one declared action performed.
    let acted = s.actions.iter().any(|a| a.performed);
    out.push(ItemOutcome {
        id: OBLIGATION_ACTION.into(),
        outcome: if acted {
            Outcome::Discharged
        } else {
            Outcome::Failed
        },
        reason: if acted {
            let ids: Vec<&str> = s
                .actions
                .iter()
                .filter(|a| a.performed)
                .map(|a| a.id.as_str())
                .collect();
            format!("actions performed: {}", ids.join(", "))
        } else {
            "no action performed".into()
        },
    });

    // HUD: drawn, with at least one named element.
    let hud_ok = s.hud.drawn && !s.hud.elements.is_empty();
    out.push(ItemOutcome {
        id: OBLIGATION_HUD.into(),
        outcome: if hud_ok {
            Outcome::Discharged
        } else {
            Outcome::Failed
        },
        reason: if hud_ok {
            format!("HUD drawn with elements: {}", s.hud.elements.join(", "))
        } else if !s.hud.drawn {
            "HUD not drawn".into()
        } else {
            "HUD drawn but no elements named".into()
        },
    });

    out
}

/// Validate a self-test report alone (protocol obligations only).
pub fn validate_self_test(s: &SelfTest) -> Report {
    let protocol = protocol_outcomes(s);
    let complete = protocol.iter().all(|i| i.outcome == Outcome::Discharged);
    Report {
        format: REPORT_FORMAT.into(),
        title: s.title.clone(),
        protocol,
        mechanics: Vec::new(),
        complete,
    }
}

/// Join a mechanics declaration with a self-test report. Every
/// declared mechanic gets exactly one itemized outcome:
/// - Discharged: it names a self-test check, that check exists, its
///   result is "pass", and (for movement-kind mechanics) the raw
///   movement evidence agrees.
/// - Failed: the named check exists and failed, or its claim is
///   contradicted by raw evidence.
/// - Open: no check named, evidence is not "self-test", or the named
///   check is absent from the report. Open is the fail-closed
///   default: an unmeasured mechanic is never silently satisfied.
pub fn validate(m: &Mechanics, s: &SelfTest) -> Report {
    let mut report = validate_self_test(s);
    report.title = m.title.clone();

    let mut items = Vec::new();
    for mech in &m.mechanics {
        let item = match (&mech.self_test_check, mech.evidence.as_str()) {
            (Some(check_id), "self-test") => match check_by_id(s, check_id) {
                Some(check) => {
                    let contradicted = mech.kind == "movement"
                        && ((check.result == "pass") != (s.player.distance > 0.0));
                    if check.result == "pass" && !contradicted {
                        ItemOutcome {
                            id: mech.id.clone(),
                            outcome: Outcome::Discharged,
                            reason: format!(
                                "discharged by self-test check {check_id:?}: {}",
                                check.detail
                            ),
                        }
                    } else if contradicted {
                        ItemOutcome {
                            id: mech.id.clone(),
                            outcome: Outcome::Failed,
                            reason: format!(
                                "check {check_id:?} claim contradicts measured evidence"
                            ),
                        }
                    } else {
                        ItemOutcome {
                            id: mech.id.clone(),
                            outcome: Outcome::Failed,
                            reason: format!(
                                "self-test check {check_id:?} reported fail: {}",
                                check.detail
                            ),
                        }
                    }
                }
                None => ItemOutcome {
                    id: mech.id.clone(),
                    outcome: Outcome::Open,
                    reason: format!(
                        "declared check {check_id:?} absent from self-test report; mechanic unmeasured"
                    ),
                },
            },
            (Some(_), other) => ItemOutcome {
                id: mech.id.clone(),
                outcome: Outcome::Open,
                reason: format!(
                    "evidence is {other:?}, not \"self-test\"; a self-test report cannot discharge it"
                ),
            },
            (None, _) => ItemOutcome {
                id: mech.id.clone(),
                outcome: Outcome::Open,
                reason: "no self_test_check named; mechanic unmeasured".into(),
            },
        };
        items.push(item);
    }
    report.complete = report.complete && items.iter().all(|i| i.outcome == Outcome::Discharged);
    report.mechanics = items;
    report
}

/// Render a report as deterministic plain text (the CLI's hand
/// surface; identical content to the JSON form).
pub fn render_text(r: &Report) -> String {
    let mut s = String::new();
    s.push_str(&format!("{} — {}\n", r.format, r.title));
    s.push_str("protocol:\n");
    for i in &r.protocol {
        s.push_str(&format!("  {} {} — {}\n", i.outcome, i.id, i.reason));
    }
    if !r.mechanics.is_empty() {
        s.push_str("mechanics:\n");
        for i in &r.mechanics {
            s.push_str(&format!("  {} {} — {}\n", i.outcome, i.id, i.reason));
        }
    }
    s.push_str(if r.complete {
        "complete: yes\n"
    } else {
        "complete: no (open or failed items remain)\n"
    });
    s
}
