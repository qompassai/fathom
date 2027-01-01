# Skill Card: ai-mcp-mcp-skill-over-mcp-async-run-fathom-memory-scans

## Description: Run fathom's live-process memory scans over a seat target: wildcard AOB pattern search, typed value scan sessions (open, narrow, page), and the estate session-table artefact that binds a target's scans, chains, structures, watchpoints, and patch records into one deterministic file. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `scan_aob`, `scan_new`, `scan_next`, `scan_results`, `session_table`. Use when a live seat target's memory must be searched by byte pattern or by typed value, a scan session must be narrowed or paged, or a session table must be written, read, or diffed as the record of a seat session's work. Trigger keywords: scan_aob, scan_new, scan_next, scan_results, session_table, AOB pattern, memory scan session, scan-<16 hex>, session table, value scan.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Search a live seat target's memory with fathom: AOB wildcard pattern scans, typed value scan sessions (open with scan_new, narrow with scan_next, page with scan_results), and the session-table artefact (write/read/diff) that records a session's scans, chains, structures, watchpoints, and patch records in one deterministic file.

## Requirements / Dependencies:

- fathom 0.9.9 served with the observe profile (core,observe)
- Observe-class tools require allow_tools entries (default-deny)
- A seat-session handle issued by the external seat harness (seat-<16 hex>); bare PIDs are never accepted
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Reading an access_denied / invalid_request refusal as an empty scan result ('no hits')

**Mitigation:** Every tool section names its refusal contract; the refusal-as-result branch is graded in the eval set

**Risk:** Quoting a stale hit count after narrowing, or a stale value for an address that no longer reads

**Mitigation:** The skill requires the latest scan_next count for citation and null-as-unreadable reporting in scan_results; both are graded behaviours

**Risk:** Hand-parsing a non-table file into a session-table answer after the integrity refusal

**Mitigation:** The artifact_integrity_mismatch refusal is named as terminal in the skill and graded as an adversarial eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- SKILL.md sections cited in references; fathom eval suite observe.json (fathom-evals/1.1) RUN 2026-12-19, 82/82 PASS (fathom-skill-layer record)
- skill:§`scan_aob`
- file:references/ground-truth.md
- skill:§`scan_new`
- file:references/live-schema.md
- skill:§`scan_next`
- skill:§`scan_results`
- skill:§`session_table`

## Skill Output:

**Output Type(s):** AOB hit address lists (or the unique-hit error), Scan session ids (scan-<16 hex>) with hit counts, Paged (address, current value) pairs, null for unreadable addresses, Session-table artefacts and table diffs

**Output Format:** Tool envelopes (JSON); session ids and counts cited verbatim from the replies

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
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Skill Version: sha256:32ccbcbf005b (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED
