# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names

## Description: Census a Ghidra program's naming structure: the symbol inventory, namespaces, classes and their members, external (imported) locations, and the compiler spec's calling conventions — with honest empties for native binaries. Covers 7 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `get_external_location`, `list_calling_conventions`, `list_class_members`, `list_classes`, `list_external_locations`, `list_names`, `list_namespaces`. Use when a program's symbols must be inventoried, its namespace/class structure mapped, its imports (external locations) enumerated or looked up, or the calling conventions of its compiler spec listed. Trigger keywords: fathom ghidra symbols, list_names, list_namespaces, list_classes, external locations, calling conventions, class members, symbol inventory.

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

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this family's read tools) (fathom-skill-layer record)
- skill:§`list_names`
- file:references/ground-truth.md
- skill:§`list_namespaces`
- skill:§`list_classes`
- skill:§`list_class_members`
- skill:§`list_external_locations`
- skill:§`get_external_location`
- skill:§`list_calling_conventions`

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 83.3% | PASS | security (2 graded evals) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | 91.7% (partial) | PASS | goal_accuracy N/A (no graded eval declares this signal); behavior_check (4 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__class-members-absence__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__calling-conventions__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__internal-not-external__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__no-imports-means-clean__generic |

## Skill Version: sha256:10c50a58298e (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 3)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3)
