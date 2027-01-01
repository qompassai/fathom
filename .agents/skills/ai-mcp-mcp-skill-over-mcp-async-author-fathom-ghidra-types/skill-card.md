# Skill Card: ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types

## Description: Author Ghidra data types through fathom: structs, unions, enums, typedefs, pointers, arrays and categories — create, clone, rename, move, delete, field-level struct editing, and applying types at addresses, under the program-DTM resolution rule (GHIDRA-F1). Covers 15 fathom tools (full section each): `add_struct_field`, `apply_data_type`, `clone_data_type`, `create_array_type`, `create_data_type_category`, `create_enum`, `create_pointer_type`, `create_struct`, `create_typedef`, `create_union`, `delete_data_type`, `modify_struct_field`, `move_data_type_to_category`, `remove_struct_field`, `rename_data_type`. Use when a Ghidra program needs a type created, cloned/renamed/moved/deleted, a struct field added, re-typed or removed, a category created, or a type applied at an address. Trigger keywords: create_struct, create_typedef, create_enum, create_union, add_struct_field, modify_struct_field, apply_data_type, ghidra data types, GHIDRA-F1, data type manager.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Author a Ghidra program's data types through fathom: create structs, unions, enums, typedefs, pointers, arrays and categories; evolve structs field by field; clone, rename, move, delete and apply types — under the program-DTM resolution rule.

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- Execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Building types over archive builtins that validate but roll back (GHIDRA-F1)

**Mitigation:** Program-types-only discipline is the workflow's rule; create_typedef's kept FAIL is cited in the skill and graded by the F1 eval

**Risk:** Deleting or renaming a type whose usages were never censused

**Mitigation:** Census-before-delete/rename discipline in the workflow; the blind-delete branch is an authored refusal eval

**Risk:** Importing create_struct's length-suffixed postcondition shape onto create_union (the GHIDRA-F2 error class)

**Mitigation:** Both postcondition shapes are stated per tool in the skill and graded in the struct-lifecycle eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/tool-catalogue.md](references/tool-catalogue.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 135 PASS / 1 FAIL (GHIDRA-F1) (fathom-skill-layer record)
- skill:§`create_struct`
- skill:§`create_union`
- skill:§`modify_struct_field`
- file:references/ground-truth.md
- skill:§`create_typedef`
- skill:§`clone_data_type`
- skill:§`rename_data_type`
- skill:§`delete_data_type`
- skill:§`create_enum`
- skill:§`create_pointer_type`
- skill:§`create_array_type`
- skill:§`create_data_type_category`
- skill:§`move_data_type_to_category`
- skill:§`apply_data_type`
- skill:§The workflow

## Skill Output:

**Output Type(s):** G2 mutation envelopes with postcondition strings (struct/union/enum/typedef/category forms), Data types in the program DTM and data defined at addresses via apply_data_type

**Output Format:** Tool envelopes (JSON); layout facts cited from postconditions and read-back layout censuses

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (2 graded evals) |
| Correctness | 100.0% | PASS | accuracy (6 graded evals) |
| Discoverability | 80.0% | PASS | skill_execution (5 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (4 graded evals); behavior_check (8 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 9 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 9 graded run(s), 8 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__struct-lifecycle__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__typedef-lifecycle__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__derived-constructors__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__category-and-apply__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__typedef-over-int-f1__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__modify-field-fit-rollback__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__delete-type-blind__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__rename-overwrite-blind__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__type-size-not-authoring__generic |

## Skill Version: sha256:fda5a86678ce (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
