# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-2d-rigs

## Description: Census 2D rigs with fathom's rig family: a loose Live2D Cubism model's moc3/model3 census, DragonBones and Spine JSON censuses, the Spine interaction-grammar census, the binary .skel reader, and recovery of Cubism model sets out of Unity installs, loose directories, or zips. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_cubism_model`, `census_dragonbones`, `census_spine_interaction_grammar`, `census_spine_json`, `read_spine_skel`, `recover_cubism_models`. Use when a 2D rig must be censused or recovered — a Cubism model's parts/parameters, a DragonBones or Spine skeleton's structure or interaction grammar, a binary .skel's contents, or Cubism model sets pulled out of a Unity title. Trigger keywords: census_cubism_model, census_dragonbones, census_spine_interaction_grammar, census_spine_json, read_spine_skel, recover_cubism_models, Live2D, Cubism, moc3, DragonBones, Spine skeleton, skel.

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
- skill:§`census_cubism_model`
- file:references/ground-truth.md
- skill:§`census_dragonbones`
- skill:§`census_spine_interaction_grammar`
- skill:§`census_spine_json`
- skill:§`read_spine_skel`
- skill:§`recover_cubism_models`

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 3 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-2d-rigs__census-cubism-model__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-2d-rigs__census-dragonbones__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-2d-rigs__cubism-no-moc3__generic |

## Skill Version: sha256:c2b6955cb4df (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 3)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3)
