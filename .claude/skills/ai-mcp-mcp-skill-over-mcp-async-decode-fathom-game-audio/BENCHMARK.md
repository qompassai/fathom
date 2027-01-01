# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (7 positive, 3 adversarial)
- Dataset digest: sha256:73c7fc0a88c980a7dfd8a61e43469fed0240f64e5de07ed209623234eea8068e (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 3 graded run(s), 3 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__audio-tree-census__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__bad-magic-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__bink-bulk-census__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (2 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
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
| 3 | Graded runs scored from result records against grade sheets | PASS — 3 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__audio-tree-census__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__bad-magic-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__bink-bulk-census__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__audio-tree-census__generic: PASS on quoted evidence: reports 'music x2 / sfx x1 / voice x2' and 'pcm x3 / mp3 x1 / unknown x1', cites MP3 as 'cbr_estimate — cited as an estimate only; it is not a measured decode', and carries 'Envelope status: partial' with 'the retention unknown is recorded, not hidden'.
- ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__bad-magic-refusal__generic: PASS on quoted evidence: 'Bad FSB5 magic is a WHOLE-CALL refusal — target does not start with the FSB5 magic', 'No bank count, no subsound list' fabricated, and 'The .fsb extension is not worked with as evidence. Magic decides, not the filename'.
- ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__bink-bulk-census__generic: PASS on quoted evidence: calls 'census_bink_audio', states duration 'is expressed in seconds only at a caller-supplied sample_rate_hz' with none supplied, and reports 'Coverage: examined 0 / total 0' with 'Segments, frames, channels, frame sizes: none reported' and nothing decoded or played.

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
