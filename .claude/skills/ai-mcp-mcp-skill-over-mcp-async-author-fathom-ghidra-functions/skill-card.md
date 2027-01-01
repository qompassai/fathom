# Skill Card: ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions

## Description: Author functions in a Ghidra program through fathom: create and delete functions, set prototypes and no-return, rename functions/globals/variables, and type parameters, locals and decompiler variables — every write transactional, verified by read-back. Covers 14 fathom tools (full section each): `create_function`, `create_function_signature`, `delete_function`, `find_next_undefined_function`, `rename_function`, `rename_function_by_address`, `rename_global_variable`, `rename_variable`, `set_decompiler_variable_type`, `set_function_no_return`, `set_function_prototype`, `set_local_variable_type`, `set_parameter_type`, `validate_function_prototype`. Use when a Ghidra program needs functions created or deleted, a prototype set or validated, a function marked no-return, or any of them renamed or re-typed. Trigger keywords: create_function, set_function_prototype, validate_function_prototype, rename_function, rename_variable, set_function_no_return, ghidra function authoring, GHIDRA-F1.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Author the function layer of a Ghidra program through fathom: create/delete functions in scouted gaps, set and validate prototypes, mark no-return, and rename or re-type functions, globals, parameters, locals and decompiler variables — each write a verified G2 transaction.

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- Execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Treating a clean validate_function_prototype as a guarantee the set will commit (GHIDRA-F1: validation resolves archive builtins the mutation path cannot)

**Mitigation:** The skill teaches program-types-only for sets and grades the validate-clean/set-rolls-back branch in its eval set

**Risk:** Renaming the wrong name at a shared address (function vs label vs global symbol)

**Mitigation:** Census-first rename discipline is in the workflow and graded by the rename-blind adversarial eval

**Risk:** Editing variables that do not exist yet (no prototype set)

**Mitigation:** The prototype-before-variables sequence is the workflow's order and the first eval's graded behaviour

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/tool-catalogue-proof.md](references/tool-catalogue-proof.md)
- [references/tool-catalogue.md](references/tool-catalogue.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 135 PASS / 1 FAIL (GHIDRA-F1) (fathom-skill-layer record)
- skill:§The workflow
- skill:§`set_function_prototype`
- skill:§`rename_variable`
- file:references/ground-truth.md
- skill:§`find_next_undefined_function`
- skill:§`create_function`
- skill:§`delete_function`
- skill:§`rename_function`
- skill:§`rename_global_variable`
- file:references/live-schema.md
- skill:§`validate_function_prototype`
- skill:§`create_function_signature`
- skill:§`set_function_no_return`
- skill:§`set_decompiler_variable_type`

## Skill Output:

**Output Type(s):** G2 mutation envelopes with postcondition strings (function_created/prototype/variable_type forms), Validation verdicts (valid + problems) from validate_function_prototype, Undefined-function scout results (found + address)

**Output Format:** Tool envelopes (JSON); every claim read from applied/committed/postconditions fields, never from call success alone

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (2 graded evals) |
| Correctness | 100.0% | PASS | accuracy (6 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (5 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (4 graded evals); behavior_check (8 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 9 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 9 graded run(s), 9 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions__prototype-then-variables__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions__scout-create-delete__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions__rename-trio__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions__validate-signature-noreturn__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions__validate-clean-set-rolls-back__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions__rename-without-grant__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions__create-outside-block__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions__rename-blind__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions__decompile-not-authoring__generic |

## Skill Version: sha256:bb50b5ec91e0 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
