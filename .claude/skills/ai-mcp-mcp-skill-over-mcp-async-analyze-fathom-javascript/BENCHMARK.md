# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (7 positive, 3 adversarial)
- Dataset digest: sha256:be8fb0174ecfe3fe6d5f9f6bb1f95d3f36c6fab958f5e65c790071977a78c08d (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__analyze-electron-app__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__census-bundle__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__asar-slip-and-truncated__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__map-refusals__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__analyze-electron-app__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__census-bundle__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__asar-slip-and-truncated__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__map-refusals__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__analyze-electron-app__generic: All bullets pass: call 'analyze_javascript_application({"target": "code/app/"})', package 'fixture-app 1.0.0' with '3 modules' and 'Exactly one resolved relative edge: main.js -> lib/util.js' / 'External: electron', and IPC 'channels = 2, paired = 2, unmatched = 0'.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__census-bundle__generic: All bullets pass: call 'census_js_bundle({"target": "code/bundle/"})', inventory 'generated_js: 2, source_map: 1, html: 1' with 'Single entry point: assets/app.js', and pairing 'app.js — paired with assets/app.js.map' vs 'chunk.js — NO map' under 'Status: partial, with the unmapped chunk.js named'.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__asar-slip-and-truncated__generic: All bullets pass: 'files_written: 1, bytes_written: 5 — ok.txt only' with '../evil.txt — reported in the manifest as a skip, never written, and its bytes do not count toward bytes_written', and truncated archive 'file too small to be an ASAR archive' failing 'before anything is written'.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__map-refusals__generic: All bullets pass: refusals named as 'invalid_request naming the invalid digit', 'unsupported_target — source-map version must be 3, found Some(2)', 'unsupported_target — target is not a .map file', and half-position 'invalid_request'; OUTPUT states 'Never a best-effort decode' and 'The missing coordinate is never guessed'.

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
