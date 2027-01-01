# Skill Card: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata

## Description: Decode packed IL2CPP metadata of the miHoYo packing class (MHY-headed global-metadata.dat + startup-metadata.dat) with fathom's decode_packed_il2cpp_metadata tool: descriptor location by signature and self-validation, descriptor-derived tables, per-record-class transforms, loud-failure identities, decoded.json + manifest.json outputs. Proven on one instance (the ZZZ build decoded by the M5 static-RE lane). Use when a lane faces an MHY-packed IL2CPP title's metadata, needs its image/method tables or token-to-name resolution, or is checking whether a new build still matches the packing class. Trigger keywords: packed IL2CPP, MHY metadata, global-metadata.dat, startup-metadata.dat, decode_packed_il2cpp_metadata, packed metadata descriptor.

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

- [references/touch-map.md](references/touch-map.md)
- SKILL.md: 'Inputs and outputs' and 'How the decode works' step 1
- skill:§Inputs and outputs
- skill:§How the decode works
- SKILL.md: 'Running it' (Corrupted-input control) and 'Validation identities'
- skill:§Running it
- skill:§Validation identities (loud failure, no partial output)
- SKILL.md: 'Proven instance and evidence' and 'Limits — read before reuse'
- skill:§Proven instance and evidence
- skill:§Limits — read before reuse
- SKILL.md: 'What this is' and 'Limits — read before reuse' (Other packers and other titles are out of scope)
- skill:§What this is
- SKILL.md: 'Validation identities (loud failure, no partial output)'
- SKILL.md: 'Limits — read before reuse'

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (4 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (4 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (tool_calls not recorded); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 6 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__decode-mhy-packed-title__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__corrupted-input-control__expert, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__stock-il2cpp-metadata-census__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__type-names-and-field-contents__expert |

## Skill Version: sha256:0557c12b62de (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo
- Grader: grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level

## Explainer figure

[The Decoder Mill](figure/explainer.html) — an isometric working model of this skill (inputs, mechanism, outputs, gates), built and audited per SK-0693. Build record: `figure/BUILD.md`; evidence: `figure/evidence/`.
