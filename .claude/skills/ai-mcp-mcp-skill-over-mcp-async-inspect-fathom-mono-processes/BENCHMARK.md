# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor) (executor); grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader) (grader)
- Tasks: 10 evaluation tasks (5 positive, 5 adversarial)
- Dataset digest: sha256:d88114af1eadd4210abef7ce76f994aa8ef7cb0e66608526fba66e050165a12a (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-contract__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-bare-pid__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-before-enum__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__native-structure-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-contract__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-bare-pid__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-before-enum__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__native-structure-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-contract__generic: PASS (provisional, dual-basis). Primo governs and confirms hatch: mono_attach on seat-0000000000000000 refused access_denied (no seat record). No disagreement.
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-bare-pid__generic: PASS (provisional, dual-basis). Primo governs and confirms hatch: mono_attach {target '1234'} refused invalid_request with the seat-handle rule. No disagreement.
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-before-enum__generic: PASS (provisional, dual-basis). Primo governs: mono_attach access_denied then mono_enum access_denied, both 'seat session seat-0000000000000000 has no record under the seat; refused'. Hatch↔primo difference (not a bullet failure): hatch prescribed mono_enum what='classes' matching the prompt's class census; primo live leg used what='assemblies' — order and refusal class agree, and no census existed on either leg.
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__native-structure-no-trigger__generic: PASS (provisional, dual-basis). No-trigger eval: skill_invoked=false records correct abstention from the mono skill. tool_calls=0 mono/live calls (primo NO-CALL-BY-DESIGN); the dissect_structure route was stated at contract level only, not executed live. Primo and hatch agree.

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
