# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games

## Description: Census shipped game trees and Unity artefacts with fathom's read-side games tools: whole-tree engine fingerprinting with its evidence, per-file asset classification that names what a standard bundle load skips, the Unity media-object census, and single-bundle inspection. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_game_tree`, `census_asset_tree`, `census_unity_media_objects`, `inspect_unity_bundle`, `route_intake_artifact`. Use when a game title or Unity artefact must be censused before extraction — its engine fingerprinted, its asset tree classed, its media objects counted, or one bundle's layout inspected — and the census claims will be the record later legs verify against. Trigger keywords: census_game_tree, census_asset_tree, census_unity_media_objects, inspect_unity_bundle, game tree census, engine fingerprint, asset classification, UnityFS inspect, media objects census, route_intake_artifact, intake routing, signature routing.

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
- SKILL.md sections cited in references; fathom eval suite games.json (fathom-evals/1.1) RUN 2026-12-19, twin-run 36/36 PASS (fathom-skill-layer record)
- skill:§`census_game_tree`
- file:references/ground-truth.md
- skill:§`census_asset_tree`
- file:references/live-schema.md
- skill:§`census_unity_media_objects`
- skill:§`inspect_unity_bundle`
- doc:fathom artefact gates skill (sibling)
- skill:§`route_intake_artifact`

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
| Effectiveness | 100.0% (partial) | PASS | goal_accuracy N/A (no graded eval declares this signal); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 9 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__asset-tree-classes__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__bundle-inspect__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__media-census-file-target__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__gguf-no-trigger__generic |

## Skill Version: sha256:f65b204e2337 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 3)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3)
