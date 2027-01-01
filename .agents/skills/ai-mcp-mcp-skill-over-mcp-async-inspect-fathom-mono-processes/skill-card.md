# Skill Card: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes

## Description: Inspect the managed runtime inside a seat target with fathom's mono family: attach through the seat-only collector, census the runtime's own metadata (assemblies, classes, fields, methods), find live instances of a class, and resolve one member to its native address, field offset, or static value. Covers 4 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `mono_attach`, `mono_enum`, `mono_instances`, `mono_resolve`. Use when a seat target's managed runtime must be attached, its assemblies/classes/fields/methods censused as the runtime reports them, the live instances of a class found, or one method or field resolved to an address, offset, or value. Trigger keywords: mono_attach, mono_enum, mono_instances, mono_resolve, Mono, IL2CPP, managed runtime census, FINDMONOMETHOD, live instances.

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
- SKILL.md sections cited in references; fathom eval suite observe.json (fathom-evals/1.1) RUN 2026-12-19, 82/82 PASS (fathom-skill-layer record)
- skill:§`mono_attach`
- file:references/ground-truth.md
- skill:§`mono_enum`
- skill:§`mono_instances`
- skill:§`mono_resolve`
- skill:§The workflow — how the family composes

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-contract__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-bare-pid__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__attach-before-enum__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes__native-structure-no-trigger__generic |

## Skill Version: sha256:26b7ee920e9f (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
