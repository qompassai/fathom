# Skill Card: ai-mcp-mcp-skill-over-mcp-async-run-fathom-async-tasks

## Description: Operate fathom's task-shaped tools across sessions: submit a long-running extraction-class call as an MCP Task in one session, persist the handle, and collect the result by handle in a fresh session — including the no-re-discover rule (a collecting session that re-runs server/discover rebinds itself and orphans prior handles with 'unknown task'; go straight to tasks/get). Covers the persistent `fathom serve --http` requirement (the Tasks store is in-process memory; a stdio spawn dies with its session and takes its handles with it), polling at the server's stated pollIntervalMs, and TTL expiry handling. Use when a fathom call must outlive its session, when collecting a previously submitted fathom task, or when a collect fails with 'unknown task'. Trigger keywords: fathom tasks, submit collect, tasks/get, cross-session collect, unknown task, no-re-discover, task handle, SEP-2663 fathom.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: [Not yet recorded]

## Requirements / Dependencies:

[Not yet recorded]

**Requires API Key or External Credential:** [Not yet recorded]

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

[Not yet recorded]

## Reference(s):

- [references/measured-basis.md](references/measured-basis.md)
- SKILL.md sections cited in references; fathom live schema + 2026-12-19 probes (fathom-skill-layer record)
- skill:§The pattern
- file:references/measured-basis.md
- skill:§Failure modes

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: UNBENCHMARKED (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | N/A | N/A | accuracy N/A (no graded eval declares this signal) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | N/A | N/A | goal_accuracy N/A (no graded eval declares this signal); behavior_check N/A (no graded eval declares this signal) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 6 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Skill Version: sha256:42f22bfa1ea0 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED

## Explainer figure

[The Persistent Server & the Handle Ledger](figure/explainer.html) — an isometric working model of this skill (inputs, mechanism, outputs, gates), built and audited per SK-0693. Build record: `figure/BUILD.md`; evidence: `figure/evidence/`.
