# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator

## Description: Census Unity animation control and game UI construction with fathom: AnimatorController topology over extracted YAML, the state-grain AnimatorController census over bundles/SerializedFiles with clip binding resolution, and the cross-engine UI-tree census. Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_animator_graph`, `census_animator_states`, `census_ui_tree`. Use when an AnimatorController's topology, parameters, transitions, or clip bindings must be censused, or a game tree's UI construction (screens, plugins, web UI) must be inventoried with its limits named. Trigger keywords: census_animator_graph, census_animator_states, census_ui_tree, AnimatorController, state machine, clip binding, UI tree, Ren'Py screens, RPG Maker plugins.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Census Unity animation control and game UI construction with fathom: AnimatorController topology over extracted YAML, the state-grain AnimatorController census over bundles/SerializedFiles with clip binding resolution, and the cross-engine UI-tree census.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets and output directories under the server's configured target roots
- Observe/execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** The target is a directory of extracted YAML: handed a file it refuses target_unavailable naming that it is not a directory — packed bundles are census_animator_states' input, not this one's.

**Mitigation:** The skill names this contract in the `census_animator_graph` section and grades it in this set's evals

**Risk:** A controller whose packed form does not decode is refused by name — never silently emptied out of the census.

**Mitigation:** The skill names this contract in the `census_animator_states` section and grades it in this set's evals

**Risk:** Engines whose UI the census cannot read (uGUI, UMG) are named limits in the evidence — never reported as 'no UI found'.

**Mitigation:** The skill names this contract in the `census_ui_tree` section and grades it in this set's evals

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`census_animator_graph`
- file:references/ground-truth.md
- skill:§`census_animator_states`
- skill:§`census_ui_tree`
- skill:§`census_game_tree`

## Skill Output:

**Output Type(s):** Tool envelopes (JSON): findings, coverage, and status per call, Manifests for the family's write-side verbs, where the family has them

**Output Format:** Tool envelopes (JSON); refusals, coverage, and named gaps cited from the envelope fields named in the skill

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
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 9 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__census-animator-graph__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__census-animator-states__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__graph-file-target__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__gguf-no-trigger__generic |

## Skill Version: sha256:6ac0b1a0bad1 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 3)
- Executor: grading-executor lane (Muse subagent, fan-out tranche 4) — hatch contract-level leg; primo confirmation leg run by coordinator via fathom 0.9.10 at /opt on primo
- Grader: grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 4, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level
