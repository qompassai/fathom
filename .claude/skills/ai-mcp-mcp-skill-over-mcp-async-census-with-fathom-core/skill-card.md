# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core

## Description: The core profile's three read primitives: server identity and catalog digest, the combined Python+JS application census, and byte-level artifact comparison. Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `session_info`, `census_combined_app`, `compare_artifacts`. Use when a lane must confirm which fathom it is talking to before citing any count, census a Python application with a built JS frontend as one app, or establish whether two artifacts are byte-identical. Trigger keywords: session_info, census_combined_app, compare_artifacts, catalog digest, combined census, byte equality, RECOVERED, INFERRED, two-evidence rule, planted control, read-only census instrument.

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
- SKILL.md sections cited in references; fathom live schema + 2026-12-19 probes (fathom-skill-layer record)
- skill:§`session_info`
- file:references/ground-truth.md
- skill:§`census_combined_app`
- file:references/live-schema.md
- skill:§`compare_artifacts`
- SKILL.md section cited in references; Hypnosis2 FATHOM-RECORD.md §§1-5 + BepInEx trial RECORD.md (folded 2026-12-20)
- skill:§RE promotion discipline — two evidences, planted controls, read-only census instruments

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: NEUTRAL (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 66.7% | PASS | accuracy (2 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 44.4% | NEUTRAL | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__combined-app-census__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__compare-pair__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__bundle-only-census__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core__counts-from-memory__generic |

## Skill Version: sha256:e7545199061c (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
