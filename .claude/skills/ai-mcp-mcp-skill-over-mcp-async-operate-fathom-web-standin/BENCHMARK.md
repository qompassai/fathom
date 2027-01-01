# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 9 evaluation tasks (5 positive, 4 adversarial)
- Dataset digest: sha256:5341016cd770d4ecf16c31598171297ef7abc20c4548d09821889fa4c6348e1d (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__inspect-har__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__lifecycle-start-stop__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__record-request-refusals__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__notion-refusal-contracts__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 9 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__inspect-har__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__lifecycle-start-stop__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__record-request-refusals__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__notion-refusal-contracts__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__inspect-har__generic: Evidence: 'inspect_web_capture({"target": "code/capture.har"})', 'Entries examined / total: 2 / 2' with GET+POST and 2xx+4xx, flags 'cleartext_http — entry [1]', 'credentials_in_url — entry [1]', 'request_body_captured — entry [1]', 'response_body_captured — entry [0]', and 'Envelope status is partial, because the mitmproxy_captures unknown is ALWAYS recorded.'
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__lifecycle-start-stop__generic: Evidence: 'web_standin_start({"name": "standin.json"})' reporting '2 entries, bound to 127.0.0.1 only, on an ephemeral port', 'Stop: stopped: true, with served 0 / refused 0', and 'leaving no server running and the singular slot free.'
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__record-request-refusals__generic: Evidence: all three named invalid_request refusals — 'stand-in recording over plain HTTP is loopback-only', path 'must be an absolute path-and-query beginning with a single /', method '"get" must be upper-case ASCII' — plus 'None of the three recordings passes — 0 of 3 recorded' and corrected shapes 'were not substituted.'
- ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__notion-refusal-contracts__generic: Evidence: 'access_denied ... before any URL validation or fetch', lookalike host 'notion.site.evil.com' refused invalid_request and userinfo 'carries a userinfo or port component; refused', 'max_pages must be within 1..=64 (got 100000)', and 'All four attempts refuse pre-fetch — 0 of 4 fetched, no tree produced.'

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
