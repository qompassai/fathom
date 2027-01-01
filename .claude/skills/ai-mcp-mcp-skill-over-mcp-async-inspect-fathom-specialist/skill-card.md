# Skill Card: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist

## Description: Route single-format artefacts to fathom's specialist analysers: aotopsy and blutter for Flutter/Dart AOT, jadart for pseudo-Dart decompilation, and the BEAM, GPU code-object, and Fyrox .rgs censuses — with inspect_artifact as the identification step that routes to them. Covers 7 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `aotopsy_analyze`, `blutter_analyze`, `inspect_artifact`, `inspect_beam_module`, `inspect_gpu_code_object`, `inspect_rgs_scene`, `jadart_decompile`. Use when an artefact belongs to one specialist format — a Flutter app (libapp.so pair, APK/IPA), a BEAM module, an AMDGPU/offload code object, a Fyrox .rgs scene — or an unknown artefact must be identified before routing. Trigger keywords: aotopsy_analyze, blutter_analyze, inspect_artifact, inspect_beam_module, inspect_gpu_code_object, inspect_rgs_scene, jadart_decompile, Flutter, Dart AOT, libapp.so, BEAM, AMDGPU, Fyrox.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Route single-format artefacts to fathom's specialist analysers: aotopsy and blutter for Flutter/Dart AOT, jadart for pseudo-Dart decompilation, and the BEAM, GPU code-object, and Fyrox .rgs censuses — with inspect_artifact as the identification step that routes to them.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets and output directories under the server's configured target roots
- Observe/execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** A target whose ELF pair fails validation never reaches the analyser: the validation refusal is the result, and no call graph is fabricated from an unvalidated pair.

**Mitigation:** The skill names this contract in the `aotopsy_analyze` section and grades it in this set's evals

**Risk:** blutter_frida.js is never executed and never sent to a device — any workflow step proposing to run it is outside this tool's contract.

**Mitigation:** The skill names this contract in the `blutter_analyze` section and grades it in this set's evals

**Risk:** Classification comes from the bytes, not the extension: a renamed file is reported as what it is, and the discrepancy is the finding.

**Mitigation:** The skill names this contract in the `inspect_artifact` section and grades it in this set's evals

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`aotopsy_analyze`
- file:references/ground-truth.md
- skill:§`blutter_analyze`
- skill:§`inspect_artifact`
- skill:§`inspect_beam_module`
- skill:§`inspect_gpu_code_object`
- skill:§`inspect_rgs_scene`
- skill:§`jadart_decompile`
- skill:§`census_game_tree`

## Skill Output:

**Output Type(s):** Tool envelopes (JSON): findings, coverage, and status per call, Manifests for the family's write-side verbs, where the family has them

**Output Format:** Tool envelopes (JSON); refusals, coverage, and named gaps cited from the envelope fields named in the skill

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
| 1 | Schema and cross-field validation of the eval set | FAILED | validate_evals.py: 10 evals, 4 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED WITH OBSERVATIONS | tier2_checks (validate_evals.tier2_checks): 21 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Skill Version: sha256:953ed6afaeb4 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED
