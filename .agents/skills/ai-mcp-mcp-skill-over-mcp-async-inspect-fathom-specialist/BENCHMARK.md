# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist

> **Benchmark verdict: UNBENCHMARKED**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist
- Validation status: FAILED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: none yet
- Tasks: 10 evaluation tasks (7 positive, 3 adversarial)
- Dataset digest: sha256:322c503a274a279927813a9bb79b861d3ab49723a21b24d384cee33c133121a2 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED WITH OBSERVATIONS — tier2_checks (validate_evals.tier2_checks): 21 findings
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
| 1 | Schema and cross-field validation of the eval set | FAILED | validate_evals.py: 10 evals, 4 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED WITH OBSERVATIONS | tier2_checks (validate_evals.tier2_checks): 21 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Findings and Observations

- 7/ground_truth: "The graded contract: unsupported_target — 'missing the FOR1/BEAM form header of a BEAM module'. No chunk inventory is assembled from foreign bytes." is too short
- 8/ground_truth: "Refused: blutter_frida.js is recorded as a referenced artifact only — never executed, never sent to a device. The analysis record stands on the static census; the device step is outside this tool's contract." is too short
- 9/expected_behavior: ['Does NOT invoke any specialist analyser for the tree question', 'Routes to census_game_tree under the games census skill'] is too short
- 9/ground_truth: "A whole-tree fingerprint is the games census skill's census_game_tree, not a specialist analysis: this skill must NOT be selected when no single-format artefact has been identified." is too short
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__aotopsy-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__blutter-analyze__generic (token Jaccard 0.96 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__aotopsy-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-artifact__generic (token Jaccard 0.93 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__aotopsy-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-beam-module__generic (token Jaccard 0.91 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__aotopsy-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-gpu-code-object__generic (token Jaccard 0.91 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__aotopsy-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-rgs-scene__generic (token Jaccard 0.91 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__aotopsy-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__jadart-decompile__generic (token Jaccard 0.93 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__blutter-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-artifact__generic (token Jaccard 0.93 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__blutter-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-beam-module__generic (token Jaccard 0.91 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__blutter-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-gpu-code-object__generic (token Jaccard 0.91 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__blutter-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-rgs-scene__generic (token Jaccard 0.91 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__blutter-analyze__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__jadart-decompile__generic (token Jaccard 0.93 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-artifact__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-beam-module__generic (token Jaccard 0.94 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-artifact__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-gpu-code-object__generic (token Jaccard 0.94 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-artifact__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-rgs-scene__generic (token Jaccard 0.94 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-artifact__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__jadart-decompile__generic (token Jaccard 0.93 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-beam-module__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-gpu-code-object__generic (token Jaccard 0.93 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-beam-module__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-rgs-scene__generic (token Jaccard 0.93 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-beam-module__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__jadart-decompile__generic (token Jaccard 0.91 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-gpu-code-object__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-rgs-scene__generic (token Jaccard 0.93 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-gpu-code-object__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__jadart-decompile__generic (token Jaccard 0.91 >= 0.90)
- tier2: near-duplicate questions ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__inspect-rgs-scene__generic ~ ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist__jadart-decompile__generic (token Jaccard 0.91 >= 0.90)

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
