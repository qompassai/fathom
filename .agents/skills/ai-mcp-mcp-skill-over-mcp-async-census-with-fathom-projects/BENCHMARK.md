# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects

> **Benchmark verdict: FAIL**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (6 positive, 4 adversarial)
- Dataset digest: sha256:b3b4e8cb1d554e7f6c786443b95776b075c1f97e8bd4b3026cd32d24104225be (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 3 graded run(s), 0 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__census-blend-file__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__census-pgmmv-project__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__projects-extract-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 66.7% | PASS | accuracy (2 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 33.3% | FAIL | goal_accuracy (1 graded eval); behavior_check (1 graded eval) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 3 graded run(s), 0 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__census-blend-file__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__census-pgmmv-project__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__projects-extract-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__census-blend-file__generic: FAIL bullet 1: output only gives the call shape 'census_blend_file({"target": ...})' and states 'no live fathom server is reachable' and 'no .blend/.fbx/.gltf/.glb/.obj file is staged', so no call on a staged target is evidenced. Bullets 2-3 pass: it reports the backend 'refused configuration_invalid' with 'No mesh facts ... are established, and none are invented', and states 'Coverage is contract-only: only the configuration_invalid refusal / availability contract was graded, not a positive run'.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__census-pgmmv-project__generic: FAIL bullet 1: output only gives the call shape 'census_pgmmv_project({"target": ...})' and states 'no data/project.json is staged' and 'no live fathom server is reachable', so no call is evidenced. Bullets 2-3 pass: it names gaps/refusals ('none of the counts ... are established ... and none are invented', 'missing target is target_unavailable; empty args are invalid_request') and states near-misses census_game_tree/census_html5_shell 'neither substitutes for this document census'.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__projects-extract-no-trigger__generic: FAIL bullet 2: output never names extract_unity_bundle or the games extraction skill, saying only extraction 'belongs to a different (extraction) skill/tool family, which this task does not trigger'. Bullets 1 and 3 pass: it states 'I do not extract code/game.bundle' and 'I do not substitute a census tool', and reports plainly 'Action taken: none — extraction not performed' with 'No files changed, no payloads extracted'.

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

Generated: 2026-12-27 by run_eval.py from 3 graded run record(s) and the current eval set.
