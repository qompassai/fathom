# Skill Card: ai-mcp-mcp-skill-over-mcp-async-tag-fathom-ghidra-functions

## Description: Work Ghidra function tags through fathom: define tags, apply and remove them per function or in batch, comment tag definitions, and query both directions — a function's tags, and the functions carrying a tag. Covers 9 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `add_function_tag`, `batch_add_function_tags`, `batch_remove_function_tags`, `create_function_tag`, `get_function_tags`, `list_function_tags`, `remove_function_tag`, `search_functions_by_tag`, `set_function_tag_comment`. Use when functions in a Ghidra program need tagging or untagging, a tag must be defined or commented, the tags on a function must be read, or the functions carrying a tag must be found through fathom. Trigger keywords: create_function_tag, add_function_tag, batch_add_function_tags, search_functions_by_tag, get_function_tags, list_function_tags, ghidra function tags.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Manage Ghidra function tags through fathom: define tags and comment their definitions, apply and remove them per function or in batch, and query both directions — a function's tags and the functions carrying a tag.

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- Execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Treating tag application as implicit definition, forking the roster

**Mitigation:** Define-before-apply is the workflow's order; the undefined-tag branch is an authored refusal eval

**Risk:** Reading a removal as deleting the tag definition

**Mitigation:** Application-vs-definition semantics are stated per tool and graded in the roster-comment-remove eval

**Risk:** Presenting a case-mismatched search's matched 0 as 'no functions carry this tag'

**Mitigation:** Exact case-sensitive matching is named in the tool section and graded by the case-sensitivity eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 135 PASS / 1 FAIL (GHIDRA-F1) (fathom-skill-layer record)
- skill:§`create_function_tag`
- skill:§`add_function_tag`
- skill:§`get_function_tags`
- skill:§`search_functions_by_tag`
- skill:§`batch_add_function_tags`
- skill:§`batch_remove_function_tags`
- skill:§`list_function_tags`
- skill:§`set_function_tag_comment`
- skill:§`remove_function_tag`
- file:references/ground-truth.md
- skill:§The workflow

## Skill Output:

**Output Type(s):** G2 mutation envelopes with postcondition strings (function_tag/tag@ forms), Tag rosters with totals, per-function tag lists, and exact-match function searches with matched counts

**Output Format:** Tool envelopes (JSON); definition vs application state always reported from the roster/per-function reads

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
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Skill Version: sha256:40bea75636e4 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED
