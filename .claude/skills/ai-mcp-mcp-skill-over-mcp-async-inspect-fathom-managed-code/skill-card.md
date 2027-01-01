# Skill Card: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code

## Description: Inspect managed binaries with fathom's managed pack: decode the packed (MHY) IL2CPP metadata class into decoded.json + manifest.json with every structural identity checked before any output, and inventory stock .NET assemblies (identity, types, methods, P/Invoke, signature digests, #US strings) — including the honest managed:false finding for a native PE. Covers 2 fathom tools, each with a full section (call shape, worked example, verification, near-miss neighbours, failure modes). Use when a .NET assembly must be inventoried (what types, methods, P/Invokes, and user strings it declares), a PE must be classified managed vs native (with the NativeAOT screen), or a packed IL2CPP title's global/startup metadata must be decoded into image/assembly/method tables. Trigger keywords: decode_packed_il2cpp_metadata, inspect_managed_assembly, packed IL2CPP, MHY metadata, GameAssembly, global-metadata.dat, ECMA-335, TypeDef, MethodDef, ImplMap, NativeAOT screen, managed assembly inventory.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Inspect managed binaries with fathom: inventory a stock .NET assembly's ECMA-335 metadata (identity, types, methods, P/Invoke, signature digests, #US strings), classify a PE as managed vs native with the NativeAOT screen, and decode the packed (MHY) IL2CPP metadata class into verified decoded.json + manifest.json tables.

## Requirements / Dependencies:

- fathom 0.9.9 served with the managed profile (core,managed)
- Targets and the decode output_dir under the server's configured target roots
- The pre-existing lane skill ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata for the packing class's deep record (cross-referenced, not duplicated)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Citing the packed decode's synthetic-instance proof as proof over real-world builds (the one real instance is seat-held)

**Mitigation:** The skill and ground truth name the limitation in the tool section, the workflow, and the decode eval's graded behaviours

**Risk:** Reading inspect_managed_assembly's inventory as a decompilation (method bodies are not decoded)

**Mitigation:** The cil_bodies unknown is carried in the tool section and graded in the mini-assembly eval

**Risk:** Patching or hand-reconstructing tables after an integrity refusal

**Mitigation:** The corrupt-identity adversarial eval grades the refusal: no output is written and none is reconstructed

## Reference(s):

- [references/decompiler-verification.md](references/decompiler-verification.md)
- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite managed.json (fathom-evals/1.1) RUN 2026-12-19, 15/15 PASS (fathom-skill-layer record)
- skill:§`decode_packed_il2cpp_metadata`
- file:references/ground-truth.md
- skill:§`inspect_managed_assembly`
- file:references/live-schema.md
- SKILL.md section 'Decompiler verification — typedef completeness and value-digest version deltas'; references/decompiler-verification.md; MAJI-RE.md §0, MAJI-CLOSURE.md §1.1/§1.7/§1.10–1.11 + Addendum A §A.1, CENSUS-0551.md (sources read firsthand 2026-12-20, G-04 fold)
- skill:§Decompiler verification — typedef completeness and value-digest version deltas
- file:references/decompiler-verification.md

## Skill Output:

**Output Type(s):** Managed assembly inventories (assembly/types/methods/pinvoke/user_strings findings), Native-PE classifications with NativeAOT screen results, decoded.json + manifest.json for packed IL2CPP instances, pinned by SHA-256

**Output Format:** Tool envelopes (JSON); decoded tables land as files under the named output_dir with the manifest's hashes as the verification record

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-synthetic__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__inspect-mini-assembly__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-corrupt-identity__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-format-refusals__generic |

## Skill Version: sha256:9c114a4942f1 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
