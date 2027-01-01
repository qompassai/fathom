# Skill Card: ai-mcp-mcp-skill-over-mcp-async-run-fathom-pointer-scans

## Description: Work fathom's pointer and watchpoint family over a seat target: snapshot the pointer graph as a deterministic pointermap, scan it backwards for restart-surviving pointer chains, re-resolve chains against a live target or a second map, and arm, read, and clear hardware data watchpoints. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `pointer_rescan`, `pointer_scan`, `pointermap_snapshot`, `watch_clear`, `watch_hits`, `watch_set`. Use when an address found in a live target must be turned into a restart-surviving pointer chain, chains must be re-validated after a restart or against a second snapshot, or a memory address must be watched for writes/accesses with an exact hit census. Trigger keywords: pointer_rescan, pointer_scan, pointermap_snapshot, watch_clear, watch_hits, watch_set, pointermap, ptrmap-, pointer chain, watchpoint, watch-<16 hex>, hardware watch.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Turn volatile addresses in a live seat target into durable facts with fathom: snapshot the pointer graph (pointermap_snapshot), scan maps backwards for module-rooted pointer chains (pointer_scan), re-resolve chains after a restart or against a second map (pointer_rescan), and arm/read/clear hardware data watchpoints (watch_set, watch_hits, watch_clear).

## Requirements / Dependencies:

- fathom 0.9.9 served with the observe profile (core,observe)
- Observe-class tools require allow_tools entries (default-deny)
- A seat-session handle issued by the external seat harness (seat-<16 hex>)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Citing a chain as a raw absolute address, which dies at the next restart

**Mitigation:** The skill requires the rooted {module, base_offset, offsets} form for every chain citation

**Risk:** Silently repairing a malformed artefact id (pmap- prefix, guessed module) and scanning the wrong artefact

**Mitigation:** Id/chain shape refusals are named as terminal in the skill; the pmap-prefix and malformed-chain branches are graded evals

**Risk:** Assuming a software watchpoint fallback exists when hardware slots are exhausted

**Mitigation:** The skill states hardware-only arming with refusal-by-name on slot exhaustion in the tool section and workflow

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- SKILL.md sections cited in references; fathom eval suite observe.json (fathom-evals/1.1) RUN 2026-12-19, 82/82 PASS (fathom-skill-layer record)
- skill:§`pointermap_snapshot`
- file:references/ground-truth.md
- skill:§`pointer_scan`
- skill:§`pointer_rescan`
- skill:§`watch_set`
- skill:§`watch_hits`
- skill:§`watch_clear`

## Skill Output:

**Output Type(s):** Pointermap ids (ptrmap-<16 hex>) with edge/module counts, Pointer chains in rooted form {module, base_offset, offsets}, Per-chain rescan survival verdicts with resolved addresses, Watch ids (watch-<16 hex>) with slot and mechanism; hit censuses with artefact hashes

**Output Format:** Tool envelopes (JSON); ids cited verbatim, chains cited only in rooted form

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

## Skill Version: sha256:f57c0810f8c4 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED
