# Skill Card: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker

## Description: Extract RPG Maker material with fathom's RPG Maker family: the RGSS archive census and extraction (RGSSAD v1/v3), MV/MZ encrypted audio and image decryption with per-file verification, the SRD compressed-data restoration to plain JSON, and the event-command parse into torogao-scene/1 event graphs. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `extract_rgss_archive`, `extract_rpgmaker_mv_audio`, `extract_rpgmaker_mv_data`, `extract_rpgmaker_mv_event_graphs`, `extract_rpgmaker_mv_images`, `inspect_rgss_archive`. Use when an RGSS archive must be censused or extracted, an MV/MZ title's encrypted audio or images must be decrypted, a compressed-only MV/MZ database must be restored to plain JSON, or MV/MZ event programs must be parsed into scene-spec event graphs. Trigger keywords: extract_rgss_archive, inspect_rgss_archive, extract_rpgmaker_mv_audio, extract_rpgmaker_mv_data, extract_rpgmaker_mv_event_graphs, extract_rpgmaker_mv_images, RGSSAD, rpgmvo, rpgmvp, SRD Data Compressor, event graphs, torogao-scene.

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
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 408/408 PASS (fathom-skill-layer record)
- skill:§`inspect_rgss_archive`
- file:references/ground-truth.md
- skill:§`extract_rgss_archive`
- skill:§`extract_rpgmaker_mv_audio`
- skill:§`extract_rpgmaker_mv_images`
- skill:§`extract_rpgmaker_mv_data`
- skill:§`extract_rpgmaker_mv_event_graphs`
- doc:fathom dialogue skill (sibling)

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: FAIL (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 55.6% | PASS | accuracy (3 graded evals) |
| Discoverability | 0.0% | FAIL | skill_execution (1 graded eval) |
| Effectiveness | 25.0% | FAIL | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__mv-audio-extract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__mv-data-contract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__compressed-to-graphs-routing__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__dialogue-no-trigger__generic |

## Skill Version: sha256:910d1fc8662f (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
