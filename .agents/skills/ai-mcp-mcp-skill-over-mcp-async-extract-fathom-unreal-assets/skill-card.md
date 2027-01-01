# Skill Card: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-unreal-assets

## Description: Extract Unreal Engine assets with fathom's write-side Unreal tools: BLAKE3-verified IoStore chunk payloads, the deterministic cooked-values document, frozen torogao-motion-clip/2 spec conversions, SHA-1-verified pak payloads, and the AES-256 key-candidate hunt that reports fingerprints and only pak-verified keys. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `convert_unreal_cooked_spec`, `extract_iostore_chunks`, `extract_unreal_cooked_values`, `extract_unreal_pak`, `scan_key_candidates`. Use when assets must come out of an Unreal title — chunk payloads from an IoStore container, cooked values as one JSON document, cooked assets converted to frozen spec documents, verified payloads from a pak — or AES-256 key candidates must be hunted in a binary and verified against a pak. Trigger keywords: convert_unreal_cooked_spec, extract_iostore_chunks, extract_unreal_cooked_values, extract_unreal_pak, scan_key_candidates, IoStore chunks, cooked values, cooked spec, pak extraction, AES key candidates, key hunt.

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
- skill:§`extract_iostore_chunks`
- file:references/ground-truth.md
- skill:§`extract_unreal_cooked_values`
- skill:§`convert_unreal_cooked_spec`
- skill:§`extract_unreal_pak`
- skill:§`scan_key_candidates`
- file:references/live-schema.md
- doc:fathom Unreal census skill (sibling)

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: FAIL (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (2 graded evals) |
| Discoverability | 0.0% | FAIL | skill_execution (1 graded eval) |
| Effectiveness | 100.0% (partial) | PASS | goal_accuracy N/A (no graded eval declares this signal); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-unreal-assets__cooked-values-contract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-unreal-assets__cooked-spec-contract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-unreal-assets__hash-gate-branch__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-unreal-assets__census-no-trigger__generic |

## Skill Version: sha256:98eedca0b4ef (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
