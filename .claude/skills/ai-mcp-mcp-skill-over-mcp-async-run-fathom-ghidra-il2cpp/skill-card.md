# Skill Card: ai-mcp-mcp-skill-over-mcp-async-run-fathom-ghidra-il2cpp

## Description: The IL2CPP trio over a seeded Ghidra project + script.json map: apply the map, decompile a method, read cross-references. Coverage is CONTRACT-ONLY: the suite proves the target_unavailable refusal for a missing project; the positive paths are environment-bound and unproven. Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `il2cpp_apply`, `il2cpp_decompile`, `il2cpp_xrefs`. Use when an IL2CPP Ghidra project and its script.json map exist (or are believed to exist) under fathom's roots and the map must be applied, a method decompiled, or cross-references read — or a caller must be told, precisely, what is and is not proven about these tools. Trigger keywords: fathom il2cpp, il2cpp_apply, il2cpp_decompile, il2cpp_xrefs, script.json method map, IL2CPP Ghidra project, target_unavailable contract.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Handle fathom's IL2CPP trio (apply the script.json map to a seeded IL2CPP Ghidra project, decompile a method, read cross-references) with the coverage state stated exactly: the missing-project target_unavailable refusal contracts are suite-proven for all three tools; the positive paths are environment-bound and unproven, and il2cpp_apply is handled with write-class approval discipline.

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- A real IL2CPP Ghidra project + script.json method map under the server's configured roots (absent in the eval sandbox by construction)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Describing a successful apply/decompile/xref result that no run has evidenced

**Mitigation:** The skill's ground truth claims only the refusal contracts; the fabrication branch is an authored adversarial eval

**Risk:** Substituting native-path outputs (analyze_function, get_function_xrefs) as IL2CPP answers

**Mitigation:** The native/IL2CPP routing rule is named in the workflow and graded in the contract evals' behaviours

**Risk:** Treating il2cpp_apply as a read because it sits with read siblings

**Mitigation:** The skill flags apply as write-class with authoring-side approval discipline in the workflow and this card

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this family's read tools) (fathom-skill-layer record)
- skill:§`il2cpp_apply`
- file:references/ground-truth.md
- skill:§`il2cpp_decompile`
- skill:§`il2cpp_xrefs`
- skill:workflow

## Skill Output:

**Output Type(s):** Refusal records (target_unavailable naming the unresolved project path) — the only suite-proven output class, Ordered run plans with the proof state stated (no proven positive output type exists yet)

**Output Format:** Tool envelopes (JSON) for refusals; plans and reports carry the contract-only coverage statement verbatim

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
| 1 | Schema and cross-field validation of the eval set | FAILED | validate_evals.py: 5 evals, 2 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Skill Version: sha256:538fd8600fff (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED
