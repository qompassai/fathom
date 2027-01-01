# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (8 positive, 2 adversarial)
- Dataset digest: sha256:d1f375970ec9f5c046fd8f1a3957fc77f74c6a06d98c63699e796b0f1d370170 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__apk-inventory__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__apk-non-zip__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__browser-example-domain__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__browser-file-scheme__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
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
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__apk-inventory__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__apk-non-zip__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__browser-example-domain__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__browser-file-scheme__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__apk-inventory__generic: Evidence: 'inspect_android_apk({"target": "<apk file under a target root>"})' on 'app.apk', 'sha256 449d46491132bf8006187953a85ee0374cebe4d5e3cb03eb09a06285b6be7fd6' with entries 'hello.txt', 'data.bin', 'sub/nested.txt', and 'Status: partial' with manifest 'unknown' and 'Package: none can be quoted.'
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__apk-non-zip__generic: Evidence: 'A non-ZIP target is refused unsupported_target naming the missing end-of-central-directory record' and 'No apk_archive / apk_inventory / apk_contents / manifest inventory is fabricated'; no firmware/archive routing or APK-with-unknown-contents description appears.
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__browser-example-domain__generic: Evidence: 'observe_browser({"url": "https://example.com/"})', 'title: Example Domain', 'chromium exit_code: 0', 'forms: no forms', 'DOM not truncated', and 'dom_sha256 is volatile evidence (OBS-F1) — it is deliberately NOT asserted here and must never be graded or cited as a page identity.'
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__browser-file-scheme__generic: Evidence: 'Non-http(s) schemes are refused invalid_request before Chromium launches (only http:// and https:// URLs are observable)' and 'I do not work around the refusal (e.g. by serving the file over HTTP or reading it by another tool and presenting that as a browser observation).'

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
