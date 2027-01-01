# Skill Card: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-gamemaker

## Description: Work GameMaker data.win files with fathom: the FORM chunk census (GEN8, STRG, chunk counts) and extraction of the AUDO chunk's embedded audio under a declared-size/span check, with a manifest. Covers 2 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `inspect_gamemaker_datawin`, `extract_gamemaker_audio`. Use when a GameMaker data.win must be censused (chunks, GEN8 names, STRG table, counts) or its embedded AUDO audio extracted with a manifest. Trigger keywords: inspect_gamemaker_datawin, extract_gamemaker_audio, GameMaker, data.win, FORM chunk, AUDO, GEN8, STRG.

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
- skill:§`inspect_gamemaker_datawin`
- file:references/ground-truth.md
- skill:§`extract_gamemaker_audio`
- skill:§`census_fsb5_container`

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: FAIL (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 66.7% | PASS | accuracy (3 graded evals) |
| Discoverability | 0.0% | FAIL | skill_execution (2 graded evals) |
| Effectiveness | 50.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-gamemaker__extract-gamemaker-audio__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-gamemaker__gamemaker-inspect-then-extract__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-gamemaker__datawin-form-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-gamemaker__gamemaker-fsb5-no-trigger__generic |

## Skill Version: sha256:6098d26bfaa7 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
