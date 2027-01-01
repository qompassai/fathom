# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games

## Description: Census web-delivered games with fathom: the NW.js/Electron shell census (runtime family, manifest claims vs structure, payload family) and the web-tree census (classification, entry documents, script and style inventories). Nothing is executed or rendered. Covers 2 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_html5_shell`, `census_web_tree`. Use when an HTML5, NW.js, or Electron game tree must be censused — its shell and payload family identified, its manifest claims checked against structure, or its documents/scripts/styles inventoried. Trigger keywords: census_html5_shell, census_web_tree, HTML5 game, NW.js, Electron shell, package.json manifest, web export, payload family.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Census web-delivered games with fathom: the NW.js/Electron shell census (runtime family, manifest claims vs structure, payload family) and the web-tree census (classification, entry documents, script and style inventories). Nothing is executed or rendered.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets and output directories under the server's configured target roots
- Observe/execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** A manifest engine claim the structure contradicts is reported as a conflict — the claim is never promoted to the payload family on the manifest's say-so.

**Mitigation:** The skill names this contract in the `census_html5_shell` section and grades it in this set's evals

**Risk:** Classification is fail-closed: a tree matching no signature is unclassified — never assigned the nearest engine.

**Mitigation:** The skill names this contract in the `census_web_tree` section and grades it in this set's evals

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`census_html5_shell`
- file:references/ground-truth.md
- skill:§`census_web_tree`
- skill:§`inspect_unity_bundle`

## Skill Output:

**Output Type(s):** Tool envelopes (JSON): findings, coverage, and status per call, Manifests for the family's write-side verbs, where the family has them

**Output Format:** Tool envelopes (JSON); refusals, coverage, and named gaps cited from the envelope fields named in the skill

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 66.7% | PASS | accuracy (2 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 66.7% | PASS | goal_accuracy (1 graded eval); behavior_check (1 graded eval) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 3 graded run(s), 1 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__census-html5-shell__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__census-web-tree__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__web-bundle-no-trigger__generic |

## Skill Version: sha256:10dee69d06b1 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo
- Grader: grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level
