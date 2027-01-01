# Skill Card: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types

## Description: Inspect a Ghidra program's data types: the program inventory and categories, the wider valid-type census, search, sizes, struct layouts, enum values, and the two validators — with the program-vs-archive distinction (GHIDRA-F1) stated wherever it bites. Covers 10 fathom tools, each with a full section (call shape, worked example, verification, near-miss neighbours, failure modes). Use when a program's data types must be inventoried or searched, a type's size or a structure's layout or an enum's values must be read, or a type name/expression must be validated before it is used in a prototype, a report, or an authoring-side call. Trigger keywords: fathom ghidra data types, list_data_types, validate_data_type, get_type_size, struct layout, enum values, valid data types, GHIDRA-F1, program types vs builtins.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Inspect and validate a Ghidra program's data types with the program-vs-archive distinction held throughout: census the program type manager and its categories, census the wider valid-type set, search program types, size named types and type expressions, read struct layouts and enum values, and validate names/expressions — flagging, before any write is planned, the types the mutation path cannot resolve (GHIDRA-F1).

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- Targets under the server's configured target roots
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Selling a read-side valid:true (archive builtin) as a write-side guarantee — the GHIDRA-F1 rollback

**Mitigation:** The distinction is the skill's governing rule, checked against list_data_types in the workflow; the write-gate branch is an authored adversarial eval

**Risk:** Interchanging the 10 program types with the 136 valid types

**Mitigation:** Both counts are taught with their sets named; the census evals grade the reconciliation

**Risk:** Inventing a size for an invalid type expression (valid:false carries no size)

**Mitigation:** The no-fabricated-size contract is graded in the bogus-type adversarial eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/tool-catalogue.md](references/tool-catalogue.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this family's read tools) (fathom-skill-layer record)
- skill:§`list_data_types`
- skill:§`list_data_type_categories`
- file:references/ground-truth.md
- skill:§`get_valid_data_types`
- skill:§`search_data_types`
- skill:§`validate_data_type_exists`
- skill:§`validate_data_type`
- skill:§`get_type_size`
- skill:§`get_data_type_size`
- skill:§`get_struct_layout`
- skill:§`get_enum_values`
- file:references/live-schema.md

## Skill Output:

**Output Type(s):** Program type inventories and category censuses, Valid-type censuses (paged to matched), Size, layout, and enum-value records, Validation verdicts (valid/exists + size + reason)

**Output Format:** Tool envelopes (JSON); verdicts read from findings, never from envelope success

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (4 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__program-type-census__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__enum-values__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__bogus-type-verdict__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__first-page-as-whole-set__generic |

## Skill Version: sha256:3266c4240c5f (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
