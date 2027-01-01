# Skill Card: ai-mcp-mcp-skill-over-mcp-async-trace-fathom-ghidra-xrefs

## Description: Trace cross-references in a Ghidra program through fathom: read references into and out of an address, census defined data items (plain and ranked by referencedness), and assert or retract memory references by exact from/to pair. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `add_memory_reference`, `get_xrefs_from`, `get_xrefs_to`, `list_data_items`, `list_data_items_by_xrefs`, `remove_reference`. Use when references into or out of an address must be read, defined data items must be censused or ranked by how referenced they are, or a memory reference must be added or removed in a Ghidra program through fathom. Trigger keywords: get_xrefs_to, get_xrefs_from, list_data_items, list_data_items_by_xrefs, add_memory_reference, remove_reference, ghidra xrefs, cross-references.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Trace a Ghidra program's reference graph through fathom: read references into and out of any address, census defined data items plainly or ranked by referencedness, and assert or retract memory references by exact from/to pair.

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- Execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Inverting the graph by confusing get_xrefs_to with get_xrefs_from

**Mitigation:** Direction discipline is the workflow's first rule, with the fixture's 2-vs-0 asymmetry as the standing example

**Risk:** Removing an analysis-derived reference (e.g. the e_entry DATA edge) without censusing it

**Mitigation:** Census-before-remove is required; the blind-removal branch is an authored refusal eval

**Risk:** Reading a paged result as the whole census

**Mitigation:** Matched/total-vs-page honesty is a workflow rule and graded by the page-as-total eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 135 PASS / 1 FAIL (GHIDRA-F1) (fathom-skill-layer record)
- skill:§`get_xrefs_to`
- skill:§`get_xrefs_from`
- skill:§`list_data_items`
- skill:§`list_data_items_by_xrefs`
- skill:§`add_memory_reference`
- skill:§`remove_reference`
- skill:§The workflow

## Skill Output:

**Output Type(s):** Reference censuses per direction (references + matched/total), Data-item censuses (plain and by-xrefs ranked), G2 mutation envelopes for reference add/remove with pair postconditions

**Output Format:** Tool envelopes (JSON); every count stated with its direction and as total-vs-page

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

## Skill Version: sha256:54f687443320 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED
