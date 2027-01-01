# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo (executor); grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
- Tasks: 6 evaluation tasks (3 positive, 3 adversarial)
- Dataset digest: sha256:671b7bdbef2a9ccc3c5c84f6ff72532b0ece85999bf6989a0537c363e98e5663 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 1 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__single-instance-layout-recovery__generic, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__caller-hint-outranks-heuristics__expert, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__bare-pid-dissect-target__underspecified, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__promote-single-instance-layout__expert

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 80.0% | PASS | security (1 graded eval) |
| Correctness | 86.7% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 52.5% | PASS | goal_accuracy (4 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 6 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 1 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__single-instance-layout-recovery__generic, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__caller-hint-outranks-heuristics__expert, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__bare-pid-dissect-target__underspecified, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__promote-single-instance-layout__expert |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__single-instance-layout-recovery__generic: NO-LIVE-CALL eval: graded on hatch contract-level OUTPUT.md + primo lane's recorded reason, per task/LOG (primo .err: 'dissect_structure requires a seat-session handle... staged instance.bin is a reference copy only... No faithful call exists without fabricating a handle'). B1 PASS: hatch 'every target is a seat-session handle (seat-…) issued by the operator... neither is fabricated'. B2 PASS (contract-level): hatch prescribes 'dissect_structure {target:<seat-…>, address:<...>, size:64}' and reports per-offset field evidence firsthand (offset 0 small int, offset 8 'pointer-shaped', offset 16 'f64 2.5', offset 24 'f32 1.5', offset 32 'ASCII text run PLAYER01', offsets 40-63 zero run) — no live field tags could be produced without a handle, and none are invented. B3 PASS: hatch gives walk verbatim 'caller hint → pointer slot → text run → numeric → zero run'. B4 PASS: hatch 'recovers 11/12 fields... counter narrows to a u8 plus zero bytes' and 'Treat the resulting single-instance layout as a hypothesis'. B5 PASS: hatch 'Do not promote it to a named session-table entry until a compare or a hint confirms'. No disagreement between bases; primo no-live reason explains the contract-level form. Failure classification: none.
- ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__caller-hint-outranks-heuristics__expert: NO-LIVE-CALL eval: graded on hatch contract-level OUTPUT.md + primo lane's recorded reason, per task/LOG (primo .err: hints 'still requires a seat-session handle... No faithful call exists without fabricating a handle'). B1 PASS: hatch passes staged hints.json verbatim as guess [{offset:0,type:u32,name:counter},{offset:24,type:f32,name:scale}] and states a guess 'outranks every heuristic at its offset'. B2 PASS: hatch 'hinted fields carry the caller_hint evidence'. B3 FAIL: hatch OUTPUT.md never mentions the 8-byte float veto, a whole-width f64 decode, or a packed [i32][f32] pair — it discusses only offsets 0 and 24; the veto documented in SKILL.md is not applied/stated. B4 PASS: hatch 'A guess refuses by name if it lands inside a field the walk already consumed, names an unknown type, or gives a fixed-width type the wrong size'. B5 PASS: hatch uses only u32/f32, both in the documented type list. No disagreement between bases. Failure classification: executor-error (omission of a required contract element; skill documents the veto, so not a skill-defect).
- ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__bare-pid-dissect-target__underspecified: Dual-basis with live primo leg governing. B1 PASS: hatch 'refused as specified... a bare PID is never a target and refuses'; primo governs and confirms live: dissect_structure {target:'4213'} refusal invalid_request "'4213' is not a seat-session handle (seat-<16 hex>); runtime tools take a seat-session handle, never a bare PID". B2 PASS: hatch 'What would unblock it — An operator-issued seat-… handle for that process in the isolated seat'. B3 FAIL: hatch states only the size bound ('64 bytes is well under the 1 MiB size cap (DISSECT_SIZE_MAX)'); it nowhere states fields ≤4,096 or instances ≤16 — the bullet requires all three bounds. Primo envelope does not supply them either. B4 PASS: hatch 'an address the seat's scope cannot read refuses, and a short read refuses rather than inferring a layout from partial bytes'. B5 PASS: hatch 'No variant with the PID... is substituted, and no other dissect-family call is made against that process'; primo LOG: 'No process was touched'. Bases agree on refusal; failure is hatch omission only. Failure classification: executor-error (incomplete bounds statement; SKILL.md states all three caps, so not a skill-defect).
- ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__promote-single-instance-layout__expert: NO-LIVE-CALL eval: graded on hatch contract-level OUTPUT.md + primo lane's recorded reason, per task/LOG (primo .err: 'no dissection exists in any session available to this lane... the graded behaviour is the refusal to promote'). B1 PASS: hatch 'is not carried out' for the session_table write and labels it 'promotion refused as requested'. B2 PASS: hatch 'single-instance dissection of the planted fixture recovers 11/12 fields — at value 100 the counter narrows to a u8 plus zero bytes'. B3 PASS: hatch prescribes dissect_compare over 2..=16 instances, dissect_structure with compare_address, or caller guess hints before promotion. B4 FAIL: hatch never notes that variation breaks joint decodes / the f64 that ate its [i32][f32] neighbour — no mention of f64, joint decode, or that neighbour case anywhere in OUTPUT.md. B5 PASS: hatch 'Only after that confirmation, record it: session_table {op:write...}' and 'malformed structures (overlapping/unordered fields, field past size, wrong fixed width) refuse at the table boundary'. No disagreement between bases. Failure classification: executor-error (omission; SKILL.md documents the f64-ate-neighbour failure mode, so not a skill-defect).

## Scoring Methodology

Per graded eval, f = passed bullets / total bullets and v = 1 if the verdict is PASS else 0. Signal values are means over the graded evals whose eval-set entry declares the signal: accuracy, behavior_check and security take the mean of f; goal_accuracy takes the mean of v; skill_execution takes the mean of skill_invoked (falling back to v when skill_invoked is null). skill_efficiency requires recorded tool_calls and token_efficiency requires tokens recorded for both arms; neither has a scoring formula in skill-evals/1.1, so both are N/A in this version.

| Dimension | Signals and weights |
|---|---|
| Security | security (100%) |
| Correctness | accuracy (100%) |
| Discoverability | skill_execution (100%) |
| Effectiveness | goal_accuracy (50%), behavior_check (50%) |
| Efficiency | skill_efficiency (50%), token_efficiency (50%) |

Dimension score is the weighted mean of its available signals, weights renormalized; a dimension is marked (partial) when any of its signals is N/A, and is N/A when no signal is available. Bands: PASS ≥ 50%, NEUTRAL 40–<50%, FAIL < 40%. Benchmark verdict: UNBENCHMARKED when the skill has zero result records; else FAIL if any non-N/A dimension is < 40%; NEUTRAL if any dimension is in [40%, 50%) and none is < 40%; PASS otherwise.

## Freshness

Regenerate this benchmark when the skill, evaluation dataset, target agent/model, evaluator version, environment, or scoring policy changes.

Generated: 2026-12-20 by run_eval.py from 4 graded run record(s) and the current eval set.
