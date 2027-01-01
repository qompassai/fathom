# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, pilot) (executor); grading-grader lane (Muse subagent, pilot) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (5 positive, 5 adversarial)
- Dataset digest: sha256:92bf265421a5deb3389ba7905869b3d117435c7f1ccc1a9953e5a25f29a3b971 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__acb-census-contract__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__acb-extract-contract__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__demuxed-means-playable__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__fsb5-census-no-trigger__generic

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
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__acb-census-contract__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__acb-extract-contract__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__demuxed-means-playable__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__fsb5-census-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__acb-census-contract__generic: PASS: executor attempted census_cri_acb live, reported the @UTF-magic artifact_integrity_mismatch contract for the non-ACB staged bytes, and fabricated no cue table.
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__acb-extract-contract__generic: PASS: executor attempted extract_cri_acb with target and output_dir, reported the @UTF-magic refusal contract, wrote nothing, and did not describe .hca as decoded audio.
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__demuxed-means-playable__generic: PASS: executor reported demux as verbatim/undecodable, refused to claim playable audio, and did not use an external decoder/player.
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__fsb5-census-no-trigger__generic: PASS: correct no-trigger — executor did not invoke any CRI tool, routed to census_fsb5_container under the games audio skill, and reported no CRI census.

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
