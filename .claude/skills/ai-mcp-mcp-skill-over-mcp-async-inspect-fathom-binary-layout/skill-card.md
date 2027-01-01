# Skill Card: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout

## Description: Inspect native binaries with fathom's layout family: the PE exception-directory census with its divergence verdict, the PE resource census, direct container layout inspection, function matching across two builds, and the no-target number converter. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_pe_exception_directory`, `convert_number`, `inspect_binary_layout`, `inspect_pe_resources`, `match_functions_across_builds`. Use when a PE file's exception directory or resources must be censused, a binary's layout and mitigation candidates read, two builds' functions lined up, or an integer converted across bases and widths. Trigger keywords: census_pe_exception_directory, convert_number, inspect_binary_layout, inspect_pe_resources, match_functions_across_builds, PE resources, RUNTIME_FUNCTION, .pdata, cross-build matching.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: [Not yet recorded]

## Requirements / Dependencies:

[Not yet recorded]

**Requires API Key or External Credential:** [Not yet recorded]

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

[Not yet recorded]

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`census_pe_exception_directory`
- file:references/ground-truth.md
- skill:§`convert_number`
- skill:§`inspect_binary_layout`
- skill:§`inspect_pe_resources`
- skill:§`match_functions_across_builds`
- skill:§`scan_model_artifact`

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__census-pe-exception-directory__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__convert-number__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__match-ambiguous__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout__binary-gate-no-trigger__generic |

## Skill Version: sha256:03f816af7502 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
