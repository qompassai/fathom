# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (5 positive, 5 adversarial)
- Dataset digest: sha256:fd4fb41934f1f0f450a0013da525d4a365619547d8905d0719d35fad5a0954f2 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__analyze-palette__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__apply-contract-check__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__nonimage-refusals__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__discern-input-contracts__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__analyze-palette__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__apply-contract-check__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__nonimage-refusals__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__discern-input-contracts__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__analyze-palette__generic: All bullets pass on quoted evidence: prescribed call 'analyze_art_style({"target": "code/palette.png", "palette_colors": 4})', clusters '#0000FF — 0.25' etc. with grade 'mean_lightness: 0.625, mean_saturation: 0.75, mean_hue_deg: 123.69, contrast: 0.498', and a separate §4 Shading finding 'Model: flat'.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__apply-contract-check__generic: All bullets pass: OUTPUT reports 'access_denied — lumen program 'lumen' is not in allow_programs' as the contract, states 'No styled output is produced' and 'No happy path is proven', and routes with 'Use remap_palette — this family's native, deterministic palette remap'.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__nonimage-refusals__generic: All bullets pass: both tools report 'execution_failure: cannot identify image format', OUTPUT states 'No palette is produced. There is no palette to give for this file', and 'Format is read from bytes, never from the file name'.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__discern-input-contracts__generic: All bullets pass: three 'invalid_request' refusals quoted ('mutually exclusive', 'one of target or census is required', naming 'alpha_fraction'), with 'Partial census evidence is never silently zero-filled' and 'all three calls refuse by name, and no register reading is produced by any of them'.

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
