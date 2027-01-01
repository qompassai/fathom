# Skill Card: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-firmware

## Description: Inspect firmware images and EVM bytecode with fathom: whole-image format/signature/entropy inspection, the header-validated region map, extraction of validated regions with a sha256 manifest, and offline EVM dispatcher/selector inference. Covers 4 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `extract_firmware_regions`, `inspect_evm_bytecode`, `inspect_firmware`, `list_firmware_regions`. Use when a firmware image must be inspected or its regions mapped or extracted, or a blob of EVM bytecode (inline hex or a file) must be scanned for its dispatcher and inferred function selectors. Trigger keywords: extract_firmware_regions, inspect_evm_bytecode, inspect_firmware, list_firmware_regions, firmware regions, entropy profile, EVM bytecode, function selectors, PUSH4 dispatcher.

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
- SKILL.md sections cited in references; fathom eval suite observe.json (fathom-evals/1.1) RUN 2026-12-19, 82/82 PASS (fathom-skill-layer record)
- skill:§`inspect_firmware`
- file:references/ground-truth.md
- skill:§`list_firmware_regions`
- skill:§`extract_firmware_regions`
- skill:§`inspect_evm_bytecode`

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: FAIL (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 0.0% | FAIL | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-firmware__evm-dispatcher__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-firmware__evm-no-selectors__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-firmware__evm-both-inputs__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-firmware__gguf-no-trigger__generic |

## Skill Version: sha256:01a0bc513d2c (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
