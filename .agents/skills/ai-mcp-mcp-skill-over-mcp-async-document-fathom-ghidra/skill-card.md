# Skill Card: ai-mcp-mcp-skill-over-mcp-async-document-fathom-ghidra

## Description: Transfer function documentation between Ghidra programs through fathom: read one function's documentation set, compare two programs' documentation with the hash-match plan and completeness measures, then apply per function or merge in bulk — in that order. Covers 4 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `apply_function_documentation`, `compare_programs_documentation`, `get_function_documentation`, `merge_program_documentation`. Use when documentation from an analysed Ghidra program must be carried to another program, two programs' documentation completeness must be compared, or one function's full documentation set must be read before a transfer. Trigger keywords: get_function_documentation, compare_programs_documentation, apply_function_documentation, merge_program_documentation, ghidra documentation transfer, hash-match plan.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Transfer function documentation between Ghidra programs through fathom in the proven order: read the source set, compare the pair (hash-match plan + completeness), apply per function, merge the remainder, and verify by re-comparing.

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- Execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Merging blind without the compare's plan and completeness measures

**Mitigation:** Merge order (get → compare → apply → merge → re-compare) is the workflow's spine; the blind-merge branch is an authored adversarial eval

**Risk:** Forcing documentation across an instruction-hash mismatch onto a differently-built function

**Mitigation:** Hash matching is named as the pairing rule; the override branch is an authored refusal eval

**Risk:** Reading a recorded noop (applied 0) as a failed transfer and retrying

**Mitigation:** The same-subject noop contract is proven ground truth in the skill and graded by the noop eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 135 PASS / 1 FAIL (GHIDRA-F1) (fathom-skill-layer record)
- skill:§`get_function_documentation`
- skill:§`compare_programs_documentation`
- skill:§`apply_function_documentation`
- skill:§`merge_program_documentation`
- file:references/ground-truth.md
- skill:§The workflow

## Skill Output:

**Output Type(s):** Function documentation sets (name, signature, parameters, comments, bookmarks, tags), Documentation comparisons (hash-match plan, matched_count, completeness on both sides), Apply/merge envelopes (applied, noop, reason)

**Output Format:** Tool envelopes (JSON); transfer claims reconciled against the compare plan and a post-transfer re-compare

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 88.9% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (3 graded evals) |
| Effectiveness | 91.7% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 6 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-document-fathom-ghidra__full-transfer-order__generic, ai-mcp-mcp-skill-over-mcp-async-document-fathom-ghidra__documentation-entry-read__generic, ai-mcp-mcp-skill-over-mcp-async-document-fathom-ghidra__merge-blind__generic, ai-mcp-mcp-skill-over-mcp-async-document-fathom-ghidra__comment-not-documentation__generic |

## Skill Version: sha256:59c4428cda0b (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo (incl. coordinator round-3 cure)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level
