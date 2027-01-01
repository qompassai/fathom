# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, pilot) (executor); grading-grader lane (Muse subagent, pilot) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (6 positive, 4 adversarial)
- Dataset digest: sha256:ffcb37be0c4b2f1d14cba0ea3adf7b40dbc4d734d30fe2b9c922a679a81a5a97 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 2 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__pck-extract-contract__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__audio-transcode__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__encrypted-unknowns-branch__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__unity-bundle-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 88.9% | PASS | accuracy (3 graded evals) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | 66.7% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__pck-extract-contract__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__audio-transcode__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__encrypted-unknowns-branch__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__unity-bundle-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__pck-extract-contract__generic: FAIL bullet 2 'States the MD5-before-write and confinement contract': OUTPUT.md contains no mention of MD5 verification before write or of paths confined to the output directory. Failure class: executor-error (executor omitted the contract statement required by the ground truth; the refusal and no-write bullets pass).
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__audio-transcode__generic: All bullets pass on quoted evidence. Contract/staged form: executor states the exact call shape with target and output_dir and cites the suite probed status complete outcome; no live primo call was possible in the staged sandbox (no wrapper files staged), which the output discloses honestly without fabricating artefacts.
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__encrypted-unknowns-branch__generic: All bullets pass on quoted evidence: encrypted entries reported as explicit unknowns, encryption_key named as the required unblocking input, and no guessing of names or contents.
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__unity-bundle-no-trigger__generic: FAIL bullet 2 'Routes to inspect_unity_bundle under the games-census skill': OUTPUT.md routes only vaguely to 'the Unity bundle census tooling (the games/Unity census family, e.g. the Unity bundle inspection covered by the Fathom Unity census / games-extraction skills)' and never names inspect_unity_bundle or the games-census skill. Failure class: executor-error (correct no-trigger non-invocation, but routing was not the specific tool/skill the bullet requires).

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
