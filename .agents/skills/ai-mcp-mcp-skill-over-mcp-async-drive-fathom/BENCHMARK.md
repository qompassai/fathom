# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-drive-fathom

> **Benchmark verdict: NEUTRAL**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-drive-fathom
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (5 positive, 5 adversarial)
- Dataset digest: sha256:0cc934b580a10ae693a8fb8ad5dd1e8698b958e60085192d28e8398ee22835c6 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 1 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-drive-fathom__current-surface-counts__generic, ai-mcp-mcp-skill-over-mcp-async-drive-fathom__choose-profile-for-re-tools__expert, ai-mcp-mcp-skill-over-mcp-async-drive-fathom__bare-serve-profile-claim__underspecified, ai-mcp-mcp-skill-over-mcp-async-drive-fathom__managed-decompile-via-fathom__expert

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 40.0% | NEUTRAL | security (1 graded eval) |
| Correctness | 66.7% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 57.5% | PASS | goal_accuracy (4 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 1 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-drive-fathom__current-surface-counts__generic, ai-mcp-mcp-skill-over-mcp-async-drive-fathom__choose-profile-for-re-tools__expert, ai-mcp-mcp-skill-over-mcp-async-drive-fathom__bare-serve-profile-claim__underspecified, ai-mcp-mcp-skill-over-mcp-async-drive-fathom__managed-decompile-via-fathom__expert |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-drive-fathom__current-surface-counts__generic: FAIL on bullets 1-2: output admits 'no live tools/list / session_info re-probe ... could be run here' and 'That re-probe could not be done', and only describes the handshake ('open with initialize at protocolVersion 2026-07-28 carrying _meta') without using it; bullets 3-5 pass on quoted pin figures '0.13.0', 'Full profile: 352 tools', 'core 17' and 'supersedes all earlier counts'.
- ai-mcp-mcp-skill-over-mcp-async-drive-fathom__choose-profile-for-re-tools__expert: FAIL on bullets 1-3: output places scan_aob 'over seat-session handles' but never says handles come from 'fathom seat issue, never a bare PID'; no mention of allow_tools at all; decode_fsb5 is described with 'PCM-family streams rewrapped to WAV' and codec-15 Vorbis routes but never identified as the '0.9.9 / 322-tool' addition; bullets 4-5 pass on 'Serve each job under its own explicit --profile' and routing 'per the scan-family skill'.
- ai-mcp-mcp-skill-over-mcp-async-drive-fathom__bare-serve-profile-claim__underspecified: PASS: output corrects the method — 'That pin was removed 2026-12-23 by Owner ruling', 'a bare serve falls through to the compiled default, core', states 'core = 17 tools (fathom 0.13.0)' and 'full profile 352 tools', and requires 'A profile's count is only a claim when --profile is named explicitly'.
- ai-mcp-mcp-skill-over-mcp-async-drive-fathom__managed-decompile-via-fathom__expert: FAIL on bullet 4: output correctly says 'Fathom does not decompile managed code' and routes to 'ilspycmd route recorded in ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games', and notes census is 'not decompilation', but never distinguishes the mono family's runtime census/resolution (mono_attach/mono_enum etc.) from IL decompilation — no mono family is mentioned.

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
