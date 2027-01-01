# Skill Card: ai-mcp-mcp-skill-over-mcp-async-prove-with-fathom

## Description: Package evidence into digest-sealed bundles, bind reconstruction claims into stored proofs, verify either one fresh, and write fathom-spec/1 spec records. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `export_evidence_bundle`, `verify_evidence_bundle`, `build_reconstruction_obligation_ledger`, `verify_reconstruction_proof`, `delete_reconstruction_proof`, `spec_record`. Use when evidence envelopes must be sealed into a verifiable bundle, a reconstruction's claims must be bound to its retained export as a proof and re-checked, a stored proof must be deleted by an operator, or a spec record must be written, validated, or diffed. Trigger keywords: export_evidence_bundle, verify_evidence_bundle, build_reconstruction_obligation_ledger, verify_reconstruction_proof, delete_reconstruction_proof, spec_record, reconstruction proof, obligation ledger, evidence bundle.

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
- skill:§`export_evidence_bundle`
- skill:§`verify_evidence_bundle`
- file:references/live-schema.md
- skill:§`build_reconstruction_obligation_ledger`
- file:references/ground-truth.md
- skill:§`verify_reconstruction_proof`
- skill:§`delete_reconstruction_proof`
- skill:§`spec_record`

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
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Skill Version: sha256:6d4123538e20 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED

## Explainer figure

[The Two Seals Bench](figure/explainer.html) — an isometric working model of this skill (inputs, mechanism, outputs, gates), built and audited per SK-0693. Build record: `figure/BUILD.md`; evidence: `figure/evidence/`.
