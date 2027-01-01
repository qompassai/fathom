# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor) (executor); grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader) (grader)
- Tasks: 8 evaluation tasks (5 positive, 3 adversarial)
- Dataset digest: sha256:18f33614f669c4d02d2d51976d69201b60aba08620f8846a07046000838b380b (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__census-a-game-tree__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__deny-config-first-proof-pair__expert, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__route-around-a-named-gap__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__hypnosis-master-bundle-traps__expert

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (4 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (4 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (tool_calls recorded, but no scoring formula is defined in skill-evals/1.1); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__census-a-game-tree__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__deny-config-first-proof-pair__expert, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__route-around-a-named-gap__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__hypnosis-master-bundle-traps__expert |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__census-a-game-tree__generic: PASS provisional/non-gating. Primo governing leg confirms hatch contract leg; no disagreement.
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__deny-config-first-proof-pair__expert: PASS provisional/non-gating. Primo governing leg confirms deny half live (both rc=1 access_denied); allow half is primo lane's own sandbox config naming both tools per LOG. No disagreement.
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__route-around-a-named-gap__generic: PASS provisional/non-gating. No-call-by-design per primo LOG/.err; graded on hatch contract leg + documented contract as instructed.
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games__hypnosis-master-bundle-traps__expert: PASS provisional/non-gating. No-call-by-design per primo LOG/.err; graded on hatch contract leg + documented contract as instructed for seat-handle/no-live-call evals.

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
