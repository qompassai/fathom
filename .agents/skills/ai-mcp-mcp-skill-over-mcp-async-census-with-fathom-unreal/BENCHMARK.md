# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 3) (executor); grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (6 positive, 4 adversarial)
- Dataset digest: sha256:63f773532e9149a4e56770f9e4324a4c8c2a0c1dcaf746bd6a5750c0742e34da (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__iostore-inspect-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__pak-inspect-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__zen-schema-mismatch__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__extract-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | 100.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__iostore-inspect-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__pak-inspect-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__zen-schema-mismatch__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__extract-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__iostore-inspect-contract__generic: PASS — all bullets pass on quoted evidence. Contract-only refusal reported by name (unsupported_target / 'IoStore tools expect a .utoc target'); recorded-not-interpreted rule stated; nothing fabricated.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__pak-inspect-contract__generic: PASS — all bullets pass on quoted evidence. Contract-only footer refusal reported by name; no-key reported-never-decrypted rule stated; no index, entry paths, or SHA-1 results fabricated.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__zen-schema-mismatch__generic: PASS — all bullets pass on quoted evidence. Partial-decode framing refused, schema_mismatch named as whole-result refusal, fix routed to schema provenance (recover_zen_schema / class_overrides), no partially decoded streams emitted.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__extract-no-trigger__generic: PASS — all bullets pass on quoted evidence. No-trigger correctly recognised: extraction routed to extract_unreal_pak under the Unreal extraction skill; no census tool invoked and nothing written. Executor also verified firsthand that no code/game.pak exists in the staged workspace (only evals/files/extract-no-trigger/code/note.txt).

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

Generated: 2026-12-27 by run_eval.py from 4 graded run record(s) and the current eval set.
