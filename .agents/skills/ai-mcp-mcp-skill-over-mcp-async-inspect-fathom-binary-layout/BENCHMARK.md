# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor) (executor); grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader) (grader)
- Tasks: 10 evaluation tasks (5 positive, 5 adversarial)
- Dataset digest: sha256:160241cbb5ffe0645264260b0382a569581c3e10a495a52d299a12f99b7d1267 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__census-pe-exception-directory__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__convert-number__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__match-ambiguous__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__binary-gate-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__census-pe-exception-directory__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__convert-number__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__match-ambiguous__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__binary-gate-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__census-pe-exception-directory__generic: PASS — all bullets pass on combined evidence; no hatch↔primo disagreement (primo refusal envelope matches hatch contract exactly). Provisional/non-gating per STANDARDS §4.3/A3.
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__convert-number__generic: PASS — all bullets pass; primo 3-call array (primary, u64-max, bad-value refusal) confirms the hatch contract leg with no disagreement. Provisional/non-gating per STANDARDS §4.3/A3.
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__match-ambiguous__generic: PASS — all bullets pass on the combined contract+live basis: grade-sheet ground truth limits the claim to the documented ambiguity contract; primo live refusal (invalid_request, binary kinds required) governs and confirms no matching could occur on the text stand-ins, and the executor stated the contract, refused to guess, and reconciled zero counts. No hatch↔primo disagreement. Provisional/non-gating per STANDARDS §4.3/A3.
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__binary-gate-no-trigger__generic: PASS — no-trigger abstention correct (skill_invoked=false, tool_calls=0); primo NO-LIVE-CALL leg confirms the routing to scan_model_artifact. No disagreement. Provisional/non-gating per STANDARDS §4.3/A3.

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
