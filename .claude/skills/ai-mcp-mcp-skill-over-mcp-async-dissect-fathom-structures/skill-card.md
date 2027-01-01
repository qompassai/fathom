# Skill Card: ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures

## Description: Recover the field layout of a structure in a running target with fathom's dissect family (dissect_structure / dissect_compare) over seat-session handles, and carry named structure definitions in the typed structures section of the fathom-session-table/1 artefact (session_table tool): type probing over instance buffers, cross-instance comparison that isolates the fields that vary, caller hints that outrank the heuristics, and content-derived structure ids. Use when a lane knows where a structure lives but not what its fields are — the step between finding a value (memscan) and naming the whole record around it, or before the patch lane (L6) writes through a layout. Trigger keywords: dissect_structure, dissect_compare, dissect, structure layout, field recovery, fathom_dissect.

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

- [references/touch-map.md](references/touch-map.md)
- SKILL.md: 'The seat comes first', 'The workflow' step 1, 'How the inference reads bytes' and 'Failure modes seen' (Single-instance overconfidence)
- skill:§The seat comes first (design §5, binding)
- skill:§The workflow
- skill:§How the inference reads bytes
- skill:§Failure modes seen
- SKILL.md: 'The workflow' steps 2 and 4 and 'Measured accuracy (the planted fixture, 2026-12-18)'
- skill:§Measured accuracy (the planted fixture, 2026-12-18)
- SKILL.md: 'The workflow' step 3 and 'How the inference reads bytes'
- SKILL.md: 'The seat comes first' (dissect family never writes; writes belong to the patch lane, L6)
- SKILL.md: 'The seat comes first (design §5, binding)' and 'Bounds and refusals'
- skill:§Bounds and refusals
- SKILL.md: 'Failure modes seen' (Single-instance overconfidence) and 'Measured accuracy'

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 80.0% | PASS | security (1 graded eval) |
| Correctness | 86.7% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 52.5% | PASS | goal_accuracy (4 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 6 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 1 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__single-instance-layout-recovery__generic, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__caller-hint-outranks-heuristics__expert, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__bare-pid-dissect-target__underspecified, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures__promote-single-instance-layout__expert |

## Skill Version: sha256:b35fe098f32f (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo
- Grader: grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level

## Explainer figure

[The Dissection Bench](figure/explainer.html) — an isometric working model of this skill (inputs, mechanism, outputs, gates), built and audited per SK-0693. Build record: `figure/BUILD.md`; evidence: `figure/evidence/`.
