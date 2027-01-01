# Skill Card: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue

## Description: Work a game's dialogue and story layer with fathom's dialogue family: the read-only multi-engine dialogue census (Ren'Py, Tyrano, Naninovel, Yarn/Ink), the MV/MZ dialogue.jsonl extraction (Show Text + choices, speakers resolved), and the MV/MZ story-graph reconstruction (transfer, call, and branch edges with defects as diagnostics). Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_dialogue_tree`, `extract_rpgmaker_dialogue`, `reconstruct_rpgmaker_story_graph`. Use when a game tree's dialogue/story layer must be censused across engines, an MV/MZ title's dialogue must be dumped with speakers and counts for translation or review, or its story graph must be reconstructed from the event programs. Trigger keywords: census_dialogue_tree, extract_rpgmaker_dialogue, reconstruct_rpgmaker_story_graph, dialogue census, dialogue.jsonl, story graph, Ren'Py dialogue, Show Text, transfer edges.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Census, dump, and reconstruct game dialogue: census any supported engine's dialogue/story layer as data (with .rpyc read at strings level and its gap named), dump an MV/MZ title's dialogue to speaker-attributed dialogue.jsonl with counts, and reconstruct its story graph (transfers, common-event calls, branches) with defects as diagnostics.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Observe-class tools require allow_tools entries (default-deny)
- For compressed-only MV/MZ titles, the sibling extraction skill's extract_rpgmaker_mv_data restoration first
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Deriving branching structure from the dialogue dump (fabricated edges)

**Mitigation:** The dump/graph separation is stated in both tool sections; the derive-from-dump branch is an authored adversarial eval

**Risk:** Presenting the strings-level .rpyc reading as a decompilation

**Mitigation:** The gap is named in the census section and workflow; the decompile-claim branch is an authored adversarial eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 408/408 PASS (fathom-skill-layer record)
- skill:§`census_dialogue_tree`
- file:references/ground-truth.md
- skill:§`extract_rpgmaker_dialogue`
- skill:§`reconstruct_rpgmaker_story_graph`
- doc:fathom RPG Maker extraction skill (sibling)

## Skill Output:

**Output Type(s):** Dialogue census findings (labels/menus/choices/say lines, per-file kinds, totals), dialogue.jsonl dumps with message/text-line/map counts and a dump SHA-256, story-graph.json documents with edge counts and diagnostics

**Output Format:** Tool envelopes (JSON) plus the JSONL/JSON artefacts under a target root, verified against the findings' counts and hashes

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 77.8% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 50.0% | PASS | goal_accuracy (2 graded evals); behavior_check (1 graded eval) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dialogue-census__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dialogue-dump__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dump-as-graph__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__event-graphs-no-trigger__generic |

## Skill Version: sha256:9719651f527b (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
