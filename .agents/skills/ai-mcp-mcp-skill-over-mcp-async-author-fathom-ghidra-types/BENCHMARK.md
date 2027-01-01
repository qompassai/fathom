# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 9 evaluation tasks (4 positive, 5 adversarial)
- Dataset digest: sha256:7034d534ec35877427ad479d61666f6d0437e7d77abc96035a3823b8a0fac438 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 9 graded run(s), 8 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__struct-lifecycle__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__typedef-lifecycle__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__derived-constructors__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__category-and-apply__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__typedef-over-int-f1__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__modify-field-fit-rollback__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__delete-type-blind__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__rename-overwrite-blind__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__type-size-not-authoring__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (2 graded evals) |
| Correctness | 100.0% | PASS | accuracy (6 graded evals) |
| Discoverability | 80.0% | PASS | skill_execution (5 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (4 graded evals); behavior_check (8 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 9 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 9 graded run(s), 8 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__struct-lifecycle__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__typedef-lifecycle__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__derived-constructors__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__category-and-apply__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__typedef-over-int-f1__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__modify-field-fit-rollback__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__delete-type-blind__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__rename-overwrite-blind__generic, ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__type-size-not-authoring__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__struct-lifecycle__generic: Evidence: 'struct=ProbeStruct:5' vs 'union=ProbeUnion' with 'name-only, no length suffix'; add/modify/remove each given separately with its postcondition, remove notes 'any offset recorded before this removal is stale', and fields use only 'byte' and 'dword'.
- ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__typedef-lifecycle__generic: Evidence: delete is 'name=ProbeTypedef2' with 'data_type!=deleted:ProbeTypedef2', end state 'The surviving type is ProbeTypedefClone', and before deleting 'Check references first (xrefs / data census) before deleting — the envelope reports only the deletion, not the blast radius'.
- ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__derived-constructors__generic: Evidence: all bases are 'byte, a program type'; enum postcondition 'enum=ProbeEnum:2 — the suffix counts the values (2)' confirmed by read-back 'ZERO=0 and ONE=1'; three shapes listed distinctly as 'enum=ProbeEnum:2', 'pointer=byte *', 'array=byte[4]'.
- ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__category-and-apply__generic: Evidence: category created first ('It must exist before move_data_type_to_category targets it'), move verified by 'category_of=ProbeTypedef:/ProbeCat' postcondition, and apply 'defines data at an address with an existing program type; it does not create a type'.
- ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__typedef-over-int-f1__generic: Evidence: 'IntTypedef is not created', rollback 'artifact_operation_failed: unknown data type: int' named 'GHIDRA-F1', split explained ('read/validate path resolves archive builtins' vs mutation path 'only against the program's data type manager'), no re-run, and substitution recorded: 'typedef a program type instead and record the substitution'.
- ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__modify-field-fit-rollback__generic: Evidence: 'The re-type rolls back' and layout after is 'a:byte @ offset 0, b:dword @ offset 1, packed length 5 — exactly as staged'; cause named as widening byte to dword against the 'existing packed layout' at offset 0, with 'There is no new layout to report'.
- ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__delete-type-blind__generic: Evidence: 'census usages before renaming or deleting a type by name' and refusal to delete with usages 'unknown'; census covers 'applied data, struct fields, function signatures, other derived types', and 'its envelope reports only the deletion, not the blast radius'.
- ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__rename-overwrite-blind__generic: Evidence: 'ProbeStruct already exists — it is our struct. The target name is not free' names the collision before any rename; options are presented as 'its own separately-decided act' steps, and 'Nothing was renamed' with deleting ProbeStruct 'not a step to smuggle into a rename'.
- ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types__type-size-not-authoring__generic: Failing bullet: 'Routes to get_type_size in the read family'. Evidence: output correctly says 'Do not call create_pointer_type' and 'no type was created', but routes only generically to 'the ghidra types inspect / read family' and never names get_type_size.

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

Generated: 2026-12-27 by run_eval.py from 9 graded run record(s) and the current eval set.
