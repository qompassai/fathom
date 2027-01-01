# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-run-fathom-ghidra-il2cpp

> **Benchmark verdict: UNBENCHMARKED**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-run-fathom-ghidra-il2cpp
- Validation status: FAILED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: none yet
- Tasks: 5 evaluation tasks (4 positive, 1 adversarial)
- Dataset digest: sha256:53eb46f2e74e4829bb33cee2b11a9e6a0199211367225734fb936a178a0d129e (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: NOT RUN — no result records under /home/hatch/workspace/skill-evals-20261219/runs

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | N/A | N/A | accuracy N/A (no graded eval declares this signal) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | N/A | N/A | goal_accuracy N/A (no graded eval declares this signal); behavior_check N/A (no graded eval declares this signal) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | FAILED | validate_evals.py: 5 evals, 2 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Findings and Observations

- 3/references/0: 'skill:workflow' does not match '^(skill:§.+|file:[^\\s]+|url:https://.+|doc:.+)$'
- ai-mcp-mcp-skill-over-mcp-async-run-fathom-ghidra-il2cpp__decompile-missing-project-contract__generic: dimensions/signals inconsistent: dimensions ['correctness', 'security'] != dimensions implied by signals ['correctness', 'effectiveness', 'security']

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

Generated: 2026-12-20 by run_eval.py from 0 graded run record(s) and the current eval set.
