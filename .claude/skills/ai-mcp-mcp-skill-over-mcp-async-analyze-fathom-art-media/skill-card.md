# Skill Card: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media

## Description: Analyse still art with fathom's art pack: the measured style spec (palette clusters, grade, shading model), the deterministic media census whose colour-zone evidence feeds hand-animation readings, the register reading itself (always partial — a still cannot determine timing), and the deterministic palette remap. apply_style_via_lumen is contract-only in the proven suite: its lumen bridge is unprovisioned in the eval environment, its happy path claimed nowhere. Covers 5 fathom tools (full section each). Use when an image's style must be measured (palette, grade, shading), a still media file censused deterministically, a still's hand-animation register and implied accent tracks discerned from census evidence, or an image remapped onto a fixed or measured palette with a verifiable output hash. Trigger keywords: analyze_art_style, apply_style_via_lumen, census_media_file, discern_hand_animation, remap_palette, style spec, hand animation discern, palette remap, ART-F1.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Analyse still art with fathom: measure a style spec (palette clusters, grade, shading model), take the deterministic media census whose colour-zone evidence feeds hand-animation readings, discern a still's animation register and implied accent tracks (always partial — timing is unknowable from a still), and remap palettes natively with a verifiable output hash.

## Requirements / Dependencies:

- fathom 0.9.9 served with the art profile (core,art)
- Execute-class tools (remap_palette, apply_style_via_lumen) require allow_tools entries (default-deny)
- A provisioned lumen program in allow_programs before apply_style_via_lumen can do anything but refuse — absent in the proven environment
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Reporting apply_style_via_lumen's allow_programs refusal as a grading, or planning on its unproven happy path

**Mitigation:** The tool is labelled contract-only in the skill, its workflow step, its ground truth, and the routing eval grades the honest report + remap_palette route

**Risk:** Comparing remap mapped/unmapped counts across modes (finding ART-F1's inconsistent definitions)

**Mitigation:** ART-F1 is stated in the tool section and graded in the nearest-remap eval's behaviours

**Risk:** Presenting a still's register reading as a complete animation plan (timing fabricated)

**Mitigation:** Status partial with cadence_and_timing named is graded in the discern eval; doctrine vs measured tracks are kept separate

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite art.json (fathom-evals/1.1) RUN 2026-12-19, 36/36 PASS (fathom-skill-layer record)
- skill:§`analyze_art_style`
- file:references/ground-truth.md
- skill:§`census_media_file`
- skill:§`discern_hand_animation`
- skill:§`remap_palette`
- skill:§`apply_style_via_lumen`

## Skill Output:

**Output Type(s):** Style specs (artwork/palette/grade/shading findings), Media censuses with register evidence, Hand-animation readings (register, accent tracks, named unknowns), Remapped PNGs under the state art-output dir with output_sha256 records

**Output Format:** Tool envelopes (JSON) plus remapped PNG files; every measured value is a pure function of the subject bytes

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__analyze-palette__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__apply-contract-check__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__nonimage-refusals__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media__discern-input-contracts__generic |

## Skill Version: sha256:19bea028f923 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
