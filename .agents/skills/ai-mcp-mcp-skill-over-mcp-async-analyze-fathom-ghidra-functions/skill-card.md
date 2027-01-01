# Skill Card: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions

## Description: Read functions in a Ghidra program: the inventory, per-function summary, signature, variables, labels, p-code, jump targets, xrefs, call graphs, instruction-byte hashes, diff and similarity — the survey-to-target read flow. Covers 16 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `analyze_function`, `diff_functions`, `find_similar_functions`, `get_bulk_function_hashes`, `get_bulk_xrefs`, `get_entry_points`, `get_function_call_graph`, `get_function_hash`, `get_function_jump_targets`, `get_function_labels`, `get_function_pcode`, `get_function_signature`, `get_function_variables`, `get_function_xrefs`, `get_full_call_graph`, `list_functions`. Use when a program's functions must be inventoried, one function must be understood (signature, variables, p-code, references), call relationships must be mapped, or functions must be identified, diffed, or matched across programs by their instruction-byte hashes. Trigger keywords: fathom ghidra functions, list_functions, analyze_function, get_function_hash, p-code, call graph, function xrefs, diff_functions, find_similar_functions, entry points.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Read a Ghidra program's functions end to end: complete the function inventory and entry-point census, take one function's summary then its focused reads (signature with its source, three variable views, stored labels, p-code, jump targets), cross-verify xrefs between the function-scoped and bulk reads, map call graphs with their partial-status unknowns, and establish function identity by the instruction-byte SHA-256 that the diff and similarity tools compare.

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- An opened, analyzed program (the ghidra projects skill's workflow first)
- Targets under the server's configured target roots
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Reading a DEFAULT-source default prototype as evidence a function takes no arguments

**Mitigation:** The signature's source is a named check in the workflow and graded in the deep-read eval

**Risk:** Claiming 'no calls / harmless' from an empty call graph whose status is partial (indirect_calls unknown)

**Mitigation:** The unknown travels with every graph report; the all-clear branch is an authored adversarial eval

**Risk:** Citing a first page of list_functions as the program's function count

**Mitigation:** Paging to more=false is step 1 of the workflow and graded in the survey eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this family's read tools) (fathom-skill-layer record)
- skill:§`list_functions`
- skill:§`get_entry_points`
- file:references/ground-truth.md
- skill:§`analyze_function`
- skill:§`get_function_signature`
- skill:§`get_function_variables`
- skill:§`get_function_labels`
- skill:§`get_function_pcode`
- skill:§`get_function_jump_targets`
- skill:§`get_function_xrefs`
- skill:§`get_bulk_xrefs`
- skill:§`get_function_call_graph`
- skill:§`get_full_call_graph`
- skill:§`get_function_hash`
- skill:§`get_bulk_function_hashes`
- skill:§`diff_functions`
- skill:§`find_similar_functions`

## Skill Output:

**Output Type(s):** Function inventories and entry-point censuses, Per-function summary, signature, variable, label, p-code, and jump-target records, Xref sets (function-scoped and bulk) and call graphs with unknowns, Function hash digests and diff/similarity verdicts

**Output Format:** Tool envelopes (JSON); digests cited verbatim with their byte basis; graph claims cited with status and unknowns

## Evaluation Summary:

Benchmark verdict: FAIL (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 88.9% | PASS | security (3 graded evals) |
| Correctness | 50.0% | PASS | accuracy (8 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 29.2% | FAIL | goal_accuracy (5 graded evals); behavior_check (6 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 10 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__survey-inventory__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__function-deep-read__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__labels-pcode-jumps__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__xref-pair__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__call-graphs__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__hash-identity__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__diff-and-similar__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__unknown-function-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__limit-zero-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__no-calls-all-clear__generic |

## Skill Version: sha256:97d895f7c216 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (Q4 tranche)
- Grader: grader agent (Q4 tranche)
