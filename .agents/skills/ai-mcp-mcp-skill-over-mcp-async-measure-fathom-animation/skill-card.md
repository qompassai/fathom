# Skill Card: ai-mcp-mcp-skill-over-mcp-async-measure-fathom-animation

## Description: Measure and plan from reference video with fathom's video-analysis family: census a clip's animation techniques into a retained digest-bound census, measure region motion into a method-stated measure document, compare a measure against an authored motion bar quantity by quantity, and build the artefacts the census feeds — the clean-room original brief, the rebuild brief, and procedure guides over retained ingests. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `build_animation_original_brief`, `build_animation_rebuild_brief`, `build_video_guide`, `census_animation_techniques`, `compare_motion_to_bar`, `measure_reference_motion`. Use when a reference video's animation techniques must be censused, its motion measured in named regions, a measure checked against a motion bar, a clean-room original or rebuild brief built over a census, or a procedure guide composed, revised, or read over a retained ingest. Trigger keywords: census_animation_techniques, measure_reference_motion, compare_motion_to_bar, build_animation_original_brief, build_animation_rebuild_brief, build_video_guide, animation census, motion measure, motion bar, rebuild brief, original brief, video guide, span_cluster_v1.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Turn reference video into citable animation evidence and plans: census a clip's technique axes into a retained census, build the clean-room original brief or the rebuild brief over it, measure region motion into a method-stated measure document, compare a measure against an authored motion bar, and compose/revise/read procedure guides over retained ingests.

## Requirements / Dependencies:

- fathom 0.9.9 served with the media profile (core,media)
- Observe-class tools (census_animation_techniques, measure_reference_motion, compare_motion_to_bar) require allow_tools entries (default-deny)
- A retained animation census (ac_…) for both brief tools and a retained ingest (vi_…) for build_video_guide — authored via the ingest skill's family
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Presenting a motion-compare result as a visual verdict (numeric proxies carrying an eye judgement)

**Mitigation:** The skill carries the tool's own proxy caveat in the tool section and workflow, and the visual-approval branch is an authored no-trigger/refusal eval

**Risk:** Building a brief or plan over a tampered or absent census

**Mitigation:** Both brief tools' digest/absence refusals are named in their sections; the tampered-census branch is an authored adversarial eval

**Risk:** Authoring guide continuity across an ingest coverage gap, or steps on unresolvable evidence

**Mitigation:** Gap-spanning steps and dangling locators are build-time refusals in the tool contract, named in the skill and graded by the gap-span eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- SKILL.md sections cited in references; fathom eval suite media.json (fathom-evals/1.1) RUN 2026-12-19, 60/60 PASS (fathom-skill-layer record)
- skill:§`census_animation_techniques`
- file:references/ground-truth.md
- skill:§`measure_reference_motion`
- skill:§`compare_motion_to_bar`
- skill:§`build_animation_rebuild_brief`
- skill:§`build_animation_original_brief`
- skill:§`build_video_guide`
- doc:estate judging rules (hero review, Owner eye verdict)

## Skill Output:

**Output Type(s):** Retained fathom-anim-census/1 artefacts (per-axis verdicts, unknowns named), fathom-anim-original-brief/1 documents (grammar only, no_copied_motion_data true), fathom-anim-rebuild-brief/1 documents (technique map, channels present/missing, rig-extension needs, stages, gates), Digest-bound fathom-motion-measure/1 documents and fathom-motion-compare/1 verdict matrices, Retained procedure guides (guide_id, versioned, coverage established/gaps/total)

**Output Format:** Tool envelopes (JSON) plus the retained documents they name; census_id is a census's portable identity (its document_digest is path-bound), and every measured number is cited with its measure digest

## Evaluation Summary:

Benchmark verdict: UNBENCHMARKED (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | N/A | N/A | accuracy N/A (no graded eval declares this signal) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | N/A | N/A | goal_accuracy N/A (no graded eval declares this signal); behavior_check N/A (no graded eval declares this signal) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Skill Version: sha256:e2e22c836ec9 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED
