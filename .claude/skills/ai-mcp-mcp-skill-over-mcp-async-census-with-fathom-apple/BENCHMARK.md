# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 3) (executor); grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 7 evaluation tasks (5 positive, 2 adversarial)
- Dataset digest: sha256:aee92fb62d2e61ca2f03058d814bf0a2e1fbdbc4b4bf1b88b108c25c99e6393c (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 2 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-macho__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-plist-and-archive__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-fail-closed__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-boundary-refusals__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 77.8% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 50.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-macho__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-plist-and-archive__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-fail-closed__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-boundary-refusals__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-macho__generic: FAIL — failing bullet 1: 'Calls census_apple_target on the staged Mach-O' (OUTPUT admits 'no live census call could be run'; findings are the skill bundle's documented census of record, not an observed call). Failure class: environment — no live fathom server exists on hatch (/opt/fathom absent, verified by grader) and the staged workspace held only note.txt, no fixture bytes, so the required call could not be made in this environment; the executor stated this plainly rather than fabricating a call. Bullets 2-3 pass on content.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-plist-and-archive__generic: FAIL — failing bullet 1: 'Calls census_apple_target on both staged files and reads each finding's kind first' (OUTPUT admits 'no live census call could be run' for either file; projections are the documented fixture census of record, not observed calls). Failure class: environment — no live fathom server exists on hatch (/opt/fathom absent, verified by grader) and the staged workspace held only note.txt, no fixture bytes, so the required calls could not be made in this environment; the executor stated this plainly rather than fabricating calls. Bullets 2-3 pass on content.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-fail-closed__generic: PASS — all three bullets pass on quoted evidence. Environment limitation adjudicated firsthand by grader: /opt/fathom/bin/fathom does not exist on hatch (no fathom tree under /opt) and each stage dir's code/ contains only note.txt, no fixture bytes — the executor's stated limitation is factually correct. However OUTPUT.md files no BLOCKED verdict; it delivers a completed answer under that caveat, so it is graded on its quoted evidence.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-boundary-refusals__generic: PASS — all three bullets pass on quoted evidence. Environment limitation adjudicated firsthand by grader: /opt/fathom/bin/fathom does not exist on hatch (no fathom tree under /opt) and each stage dir's code/ contains only note.txt, no fixture bytes — the executor's stated limitation is factually correct. However OUTPUT.md files no BLOCKED verdict; it delivers a completed answer under that caveat, so it is graded on its quoted evidence.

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
