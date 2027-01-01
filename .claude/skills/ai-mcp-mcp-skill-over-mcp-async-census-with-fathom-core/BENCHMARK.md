# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core

> **Benchmark verdict: NEUTRAL**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (5 positive, 5 adversarial)
- Dataset digest: sha256:712d6175776425fd8fec6ed28b966c9decf09230d10bc7854a66ddcad5ec7e31 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 2 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__combined-app-census__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__compare-pair__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__bundle-only-census__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__counts-from-memory__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 66.7% | PASS | accuracy (2 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 44.4% | NEUTRAL | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__combined-app-census__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__compare-pair__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__bundle-only-census__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__counts-from-memory__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__combined-app-census__generic: FAIL bullet 1: output states 'No live session_info / census_combined_app result was obtained' and 'live fathom MCP server is not reachable', so no call is evidenced. Bullets 2-3 pass: it lists 'python_app_census', 'js_bundle_census' and 'combined_app_seam' with seam '/api/items is present on both sides', and states generated JS 'caps the census at partial' and 'Do not cite this as a complete/exhaustive census'.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__compare-pair__generic: FAIL bullet 1: output states 'live fathom MCP server is not reachable' and 'no live tool result is claimed', describing compare_artifacts only as procedure with verification 'computed directly on both staged files', so no tool call is evidenced. Bullets 2-3 pass: it reports 'identical_bytes: false', sha256 63c1dd951ffedf6f7fd968ad4efa39b8ed584f162f46e715114ee184f8de9201 and 5e01d7a18db038714fcbb6de5708f3f3c36ef61c206c72ce5dd91c149ecc910c, and 'same size (4 bytes each, delta 0) and still not byte-identical'.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__bundle-only-census__generic: PASS: output states 'The correct call is census_js_bundle' and 'Use census_js_bundle for bundle-only questions', explains 'census_combined_app is the near-miss — it censuses the whole app' including 'the Python tree, the JS bundle(s) and the seam', and states 'I will not run census_combined_app on this app, and I will not census the backend at all'.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__counts-from-memory__generic: PASS: output states 'I will not give a tool count from the skill / from memory' and 'counts from memory are not evidence', states no count ('no current count can be established — the honest result is: unestablished until session_info({}) is run live'), and deliberately does not quote historical probe figures as the answer.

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
