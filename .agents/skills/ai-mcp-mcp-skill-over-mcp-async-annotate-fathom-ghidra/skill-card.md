# Skill Card: ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra

## Description: Annotate a Ghidra program through fathom: labels (single and batch), comments of every kind (EOL, plate, decompiler, disassembly; single, batch, and function-wide clear), and bookmarks — with comment reads proving what is stored. Covers 17 fathom tools (full section each): `batch_create_labels`, `batch_delete_labels`, `batch_set_comments`, `clear_function_comments`, `create_label`, `delete_bookmark`, `delete_label`, `get_comment`, `get_plate_comment`, `list_bookmarks`, `rename_data`, `rename_label`, `set_bookmark`, `set_comment`, `set_decompiler_comment`, `set_disassembly_comment`, `set_plate_comment`. Use when a Ghidra program needs labels created, renamed or deleted (singly or in batch), comments set or cleared on any surface, a plate comment read or written, or bookmarks set, listed or deleted through fathom. Trigger keywords: create_label, batch_create_labels, set_comment, set_plate_comment, get_comment, list_bookmarks, set_bookmark, rename_label, ghidra annotation, plate comment, bookmark.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Annotate a Ghidra program through fathom: create/rename/delete labels singly or in batch, set and clear comments on the EOL, plate, decompiler and disassembly surfaces, and manage bookmarks — verifying every write against the recorded-absence baselines.

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- Execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Reporting a batch as complete when entries were refused (partial-failure rounding)

**Mitigation:** Applied-count reconciliation is the workflow's batch discipline and is graded by the partial-failure eval

**Risk:** Erasing a function body's comments blind with clear_function_comments

**Mitigation:** Census-before-clear is required in the workflow; the blind-clear branch is an authored refusal eval

**Risk:** Renaming the wrong symbol at an address (label vs data vs function)

**Mitigation:** The wrong-object risk is named per rename tool; the function-rename no-trigger eval grades the routing

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/tool-catalogue-proof.md](references/tool-catalogue-proof.md)
- [references/tool-catalogue.md](references/tool-catalogue.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 135 PASS / 1 FAIL (GHIDRA-F1) (fathom-skill-layer record)
- skill:§`create_label`
- skill:§`rename_label`
- skill:§`delete_label`
- skill:§`batch_create_labels`
- skill:§`batch_delete_labels`
- skill:§`set_comment`
- skill:§`set_plate_comment`
- skill:§`get_plate_comment`
- skill:§`get_comment`
- skill:§`set_decompiler_comment`
- skill:§`set_disassembly_comment`
- skill:§`clear_function_comments`
- skill:§`set_bookmark`
- skill:§`list_bookmarks`
- skill:§`delete_bookmark`
- skill:§`batch_set_comments`
- skill:§`rename_data`
- file:references/ground-truth.md
- skill:§The workflow

## Skill Output:

**Output Type(s):** G2 mutation envelopes with postcondition strings (label/comment/bookmark forms), Comment reads (per-address, per-kind) and bookmark censuses with totals

**Output Format:** Tool envelopes (JSON); batch outcomes reconciled from applied counts against submitted entries

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (8 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (7 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (6 graded evals); behavior_check (9 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 10 graded run(s), 10 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__label-lifecycle__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-labels-roundtrip__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__comment-surfaces-readback__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__pinned-comments-and-clear__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__bookmark-roundtrip__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-comments-and-rename-data__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__label-bad-address__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-partial-failure-reading__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__clear-comments-blind__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__rename-function-not-annotation__generic |

## Skill Version: sha256:6a5ad81db88d (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
