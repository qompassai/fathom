# Skill Card: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-intake

## Description: Operate fathom's corpus intake gate: sandbox preflight, corpus declaration, screening into quarantine, declaration verification, and the post-extraction translation cue. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `intake_preflight`, `intake_declare`, `intake_screen`, `intake_verify_declaration`, `intake_cue_translation`. Use when an artefact or corpus must enter the estate through fathom's gate, a declaration must be built or checked, a screen verdict must be read, or a completed extraction must emit its ardor cue. Trigger keywords: fathom intake, intake_preflight, intake_declare, intake_screen, intake_verify_declaration, intake_cue_translation, corpus declaration, SCREEN verdict, quarantine.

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
- SKILL.md sections cited in references; fathom live schema + 2026-12-19 probes (fathom-skill-layer record)
- skill:§The workflow — how the family composes
- skill:§`intake_declare`
- file:references/live-schema.md
- skill:§`intake_verify_declaration`
- skill:§`intake_screen`
- file:references/ground-truth.md
- skill:§`intake_cue_translation`
- skill:§`intake_preflight`
- doc:fathom artefact gates skill (sibling)

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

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
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Skill Version: sha256:da5690008711 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED

## Explainer figure

[The Corpus Gate Line](figure/explainer.html) — an isometric working model of this skill (inputs, mechanism, outputs, gates), built and audited per SK-0693. Build record: `figure/BUILD.md`; evidence: `figure/evidence/`.
