# Skill Card: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin

## Description: Work fathom's web pack: inspect HAR captures (inventory plus derived payload-exposure flags), and run the stand-in lifecycle — record a site's answers into a digest-sealed fathom-standin/1 recording (credential-shaped headers dropped at record time), verify it, replay it as a loopback-only mock server, and stop it with served/refused counts. web_notion_tree is covered on its pre-fetch refusal contracts only; no positive extraction is proven. Covers 6 fathom tools (full section each). Use when a HAR capture must be inventoried and its payload exposures assessed, a site's answers recorded into a replayable stand-in, a recording verified, or a verified recording replayed locally and stopped with its counts. A public Notion page's tree reaches only web_notion_tree's proven contracts. Trigger keywords: inspect_web_capture, web_notion_tree, web_standin_record, web_standin_start, web_standin_stop, web_standin_verify, HAR inventory, payload exposure, fathom-standin, stand-in recording, mock replay.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Inspect HAR captures (inventory + derived payload-exposure flags) and run fathom's web stand-in lifecycle: record a site's answers into a digest-sealed fathom-standin/1 recording with credential-shaped headers dropped at record time, verify it by recomputed digests, replay it loopback-only, and stop it with its served/refused counts.

## Requirements / Dependencies:

- fathom 0.9.9 served with the web profile (core,web)
- Observe/execute-class tools require allow_tools entries (default-deny)
- A loopback origin (or HTTPS base URL) for recordings; replay binds 127.0.0.1 only
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Claiming a proven Notion extraction (web_notion_tree is refusal-contract only in the suite)

**Mitigation:** The contract-only status is stated in the tool section, the workflow, the ground truth, and graded in the notion evals

**Risk:** Replaying or trusting a mutated recording

**Mitigation:** Verify-before-replay is a workflow step; tamper and traversal refusals are authored adversarial evals, and start re-verifies at load

**Risk:** Leaking credential-shaped headers through a recording

**Mitigation:** Headers are dropped at record time by the tool's contract; dropped_headers is a graded field in the record and verify evals

**Risk:** Leaving the singular replay slot running after a task

**Mitigation:** The lifecycle eval grades stop-with-counts as the closing act; double-start refuses until stop

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite web.json (fathom-evals/1.1) RUN 2026-12-19, 31/31 PASS (fathom-skill-layer record)
- skill:§`inspect_web_capture`
- file:references/ground-truth.md
- skill:§`web_standin_record`
- skill:§`web_standin_verify`
- skill:§`web_standin_start`
- skill:§`web_standin_stop`
- skill:§`web_notion_tree`

## Skill Output:

**Output Type(s):** HAR inventory + payload_exposure findings with entry indexes, fathom-standin/1 recordings under the web state dir, Verify verdicts (valid, format/version, entries, digest), Replay start/stop reports (loopback URL, served/refused counts)

**Output Format:** Tool envelopes (JSON) plus recording files in the stand-in dir; trust is read from verify results, never from a recording's own header

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 9 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__inspect-har__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__lifecycle-start-stop__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__record-request-refusals__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin__notion-refusal-contracts__generic |

## Skill Version: sha256:340826b7afc1 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
