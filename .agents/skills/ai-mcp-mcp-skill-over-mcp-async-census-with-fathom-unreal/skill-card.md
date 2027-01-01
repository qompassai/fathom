# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal

## Description: Census Unreal Engine artefacts with fathom's read-side Unreal tools: one .uasset package's summary map and its export property payloads, one Zen (IoStore) package through the shared export core, one .utoc container's chunk directory, one .pak archive's SHA-1-verified index, and recovery of a .usmap Zen schema from a shipping executable's own reflection data. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_uasset`, `census_zen_package`, `inspect_iostore_container`, `inspect_uasset_package`, `inspect_unreal_pak`, `recover_zen_schema`. Use when an Unreal title's packages, Zen/IoStore containers, or paks must be censused before extraction — a package's map or property payloads read, a Zen package walked with or without a schema, a container's chunk directory read, a pak's index verified, or a .usmap schema recovered from the shipping executable. Trigger keywords: census_uasset, census_zen_package, inspect_iostore_container, inspect_uasset_package, inspect_unreal_pak, recover_zen_schema, uasset, Zen package, IoStore, utoc, unreal pak, usmap, schema recovery.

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
- skill:§`inspect_uasset_package`
- file:references/ground-truth.md
- skill:§`census_uasset`
- skill:§`inspect_iostore_container`
- skill:§`census_zen_package`
- skill:§`inspect_unreal_pak`
- skill:§`recover_zen_schema`
- doc:fathom Unreal extraction skill (sibling)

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
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__iostore-inspect-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__pak-inspect-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__zen-schema-mismatch__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal__extract-no-trigger__generic |

## Skill Version: sha256:b680511d4fdc (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 3)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3)
