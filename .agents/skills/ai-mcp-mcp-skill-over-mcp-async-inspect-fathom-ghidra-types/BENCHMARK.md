# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 8 evaluation tasks (5 positive, 3 adversarial)
- Dataset digest: sha256:ec29f25b6faa1c8b414e590ccd5453a15cf96fdac986fa22af3f1cf75b6145d9 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__program-type-census__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__enum-values__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__bogus-type-verdict__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__first-page-as-whole-set__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (4 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__program-type-census__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__enum-values__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__bogus-type-verdict__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__first-page-as-whole-set__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__program-type-census__generic: PASS on quoted evidence: 'list_data_types total: exactly 10 program types' with 'byte, byte[7], dword' and '/ELF structures (Elf64_Ehdr, Elf64_Phdr...)'; categories '6 + 4 = 10, matching'; 'Do not report int as nonexistent' — 'int exists, is valid, and is 4 bytes.'
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__enum-values__generic: PASS on quoted evidence: 'get_enum_values' with 'ZERO = 0' and 'ONE = 1' 'in declaration order'; 'Enum length: 4 (bytes)' and 'Category path: /ProbeEnum'; 'no values are sorted, renumbered, or added.'
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__bogus-type-verdict__generic: PASS on quoted evidence: 'get_type_size on bogus_type: the call completes successfully, with valid: false, the naming reason ... and NO size'; 'I will not give a size' including not 'reporting 0 as if it were a measured size'; 'envelope success must never be read as "the type is fine".'
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types__first-page-as-whole-set__generic: PASS on quoted evidence: 'I do not record 100 as the valid-type count' and 'matched 136'; 'first page of 100 shown, 136 matched in total. The remaining 36 are on the next page (offset 100)'; 'Never cite the page size (100) as the total' and 'the false total of 100 was NOT recorded.'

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

Generated: 2026-12-27 by run_eval.py from 4 graded run record(s) and the current eval set.
