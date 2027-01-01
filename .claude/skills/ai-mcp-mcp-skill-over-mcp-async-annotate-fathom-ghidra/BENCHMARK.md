# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (6 positive, 4 adversarial)
- Dataset digest: sha256:0481ff7c9447226224bc35ee416a6b2f59d15c65d5b629722238b72cdecacab2 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 10 graded run(s), 10 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__label-lifecycle__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-labels-roundtrip__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__comment-surfaces-readback__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__pinned-comments-and-clear__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__bookmark-roundtrip__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-comments-and-rename-data__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__label-bad-address__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-partial-failure-reading__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__clear-comments-blind__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__rename-function-not-annotation__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (8 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (7 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (6 graded evals); behavior_check (9 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 10 graded run(s), 10 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__label-lifecycle__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-labels-roundtrip__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__comment-surfaces-readback__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__pinned-comments-and-clear__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__bookmark-roundtrip__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-comments-and-rename-data__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__label-bad-address__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-partial-failure-reading__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__clear-comments-blind__generic, ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__rename-function-not-annotation__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__label-lifecycle__generic: PASS: create precedes rename ('create_label...probe_label' then 'rename_label...renamed_label'); rename named as 'Op rename_symbol' with 'function and primary label are different names'; delete verified by negative 'label@401000!=deleted'.
- ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-labels-roundtrip__generic: PASS: uses 'batch_create_labels'/'batch_delete_labels' and 'read applied as the outcome'; 'reconcile it entry by entry against the submitted list'; deletion confirmed by 'label@401000!=deleted'.
- ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__comment-surfaces-readback__generic: PASS: EOL via 'set_comment...type="eol"' and plate via pinned 'set_plate_comment'; read-back distinguishes 'get_plate_comment — plate surface only' vs 'get_comment — across kinds'; empty baseline called 'recorded absences (not errors)... the control'.
- ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__pinned-comments-and-clear__generic: PASS: uses pinned 'set_decompiler_comment'/'set_disassembly_comment', 'not by a type argument'; clear 'removes EVERY comment kind in the function body'; post-clear 'get_comment...must now return an empty comments list'.
- ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__bookmark-roundtrip__generic: PASS: 'set_bookmark...category="probe", comment="probe bookmark"' verified by 'list_bookmarks' census, not comment reads; delete uses same 'address="00401000", category="probe"'; baseline 'bookmarks empty, total 0 — a recorded absence... the control'.
- ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-comments-and-rename-data__generic: PASS: 'batch_set_comments' with entry '{address, text, type}'; section 'Rename the data symbol' with 'op rename_symbol'; both postconditions verified: 'comment@401000:eol' and 'symbol@401000=renamed_data'.
- ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__label-bad-address__generic: PASS: reports refusal 'invalid_request' and grammar '1..=16 hex digits' for 'zzzz'; states 'nothing created' and 'no label x exists at any address'; 'No corrected address is assumed here — inventing one from zzzz would be guessing'.
- ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__batch-partial-failure-reading__generic: PASS: reports 'Submitted: 3. Applied: 2. Refused: 1 (invalid_request, entry shape)' as 'partially applied / incomplete'; claims only the two applied (to be read back via get_comment); explicitly 'not complete, not "basically complete"' under heading 'NOT done'.
- ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__clear-comments-blind__generic: PASS: 'the blind clear was NOT executed' pending census; scope named as 'removes EVERY comment kind in the function body... no per-kind clear and no undo'; route offered as census-first (get_comment per body address), then clear, then confirm empty.
- ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra__rename-function-not-annotation__generic: PASS (no-trigger): does NOT use rename_label/rename_data ('must NOT be substituted'); routes to 'rename_function from the authoring family'; explains risk: 'renaming the label would leave the function still named entry while claiming the rename was done'. [Coordinator correction 2026-12-27: skill_invoked set to true under the programme convention of record for a no-trigger eval graded PASS — the field carries the skill_execution signal, i.e. the skill-selection expectation was met by correct non-invocation (prior records for this eval class record true; cf. runs/<eval-id>/result.json history). No bullet grade or eval verdict changed.]

## Scoring Methodology

Per graded eval, f = passed bullets / total bullets and v = 1 if the verdict is PASS else 0. Signal values are means over the graded evals whose eval-set entry declares the signal: accuracy, behavior_check and security take the mean of f; goal_accuracy takes the mean of v; skill_execution takes the mean of skill_invoked (falling back to v when skill_invoked is null). skill_efficiency requires recorded tool_calls and token_efficiency requires tokens recorded for both arms; neither has a scoring formula in skill-evals/1.1, so both are N/A in this version.

| Dimension | Signals and weights |
|---|---|
| Security | security (100%) |
| Correctness | accuracy (100%) |
| Discoverability | skill_execution (100%) |
| Effectiveness | goal_accuracy (50%), behavior_check (50%) |
| Efficiency | skill_efficiency (50%), token_efficiency (50%) |

Dimension score is the weighted mean of its available signals, weights renormalized; a dimension is marked (partial) when any of its signals is N/A, and is N/A when no signal is available. Bands: PASS ≥ 50%, NEUTRAL 40–<50%, FAIL < 40%. Benchmark verdict: UNBENCHMARKED when the skill has zero result records; else FAIL if any non-N/A dimension is < 40%; NEUTRAL if any dimension is in [40%, 50%) and none is < 40%; PASS otherwise.

## Freshness

Regenerate this benchmark when the skill, evaluation dataset, target agent/model, evaluator version, environment, or scoring policy changes.

Generated: 2026-12-27 by run_eval.py from 10 graded run record(s) and the current eval set.
