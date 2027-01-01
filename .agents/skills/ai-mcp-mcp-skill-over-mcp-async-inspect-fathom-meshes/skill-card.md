# Skill Card: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-meshes

## Description: Inspect 3D models with fathom's mesh family: the pack-level GLB rig census, the measured glTF geometry census, the glTF model census, the VRM census and humanoid verification, and the native FBX binary census. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_glb_rigpack`, `census_gltf_geometry`, `census_vrm`, `inspect_fbx_binary`, `inspect_gltf_model`, `verify_vrm_humanoid`. Use when a glTF, GLB, VRM, or FBX binary model must be inspected — its structure, its measured geometry, a directory's rig population, a VRM's expressions/springs/meta, or a humanoid mapping's correctness. Trigger keywords: census_glb_rigpack, census_gltf_geometry, census_vrm, inspect_fbx_binary, inspect_gltf_model, verify_vrm_humanoid, glTF, GLB, VRM, humanoid, FBX binary, manifold.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Inspect 3D models with fathom's mesh family: the pack-level GLB rig census, the measured glTF geometry census, the glTF model census, the VRM census and humanoid verification, and the native FBX binary census.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets and output directories under the server's configured target roots
- Observe/execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** A file target refuses target_unavailable naming that the target is not a directory — the pack census never degrades to a one-file census.

**Mitigation:** The skill names this contract in the `census_glb_rigpack` section and grades it in this set's evals

**Risk:** External-buffer and data-URI-buffer .gltf files are refused by name — only GLB-carried (single-buffer) geometry is censused, however valid the JSON is.

**Mitigation:** The skill names this contract in the `census_gltf_geometry` section and grades it in this set's evals

**Risk:** An unrecognised licence claim in the meta block is refused, never defaulted to a known licence — the block is carried verbatim precisely so the claim can be checked.

**Mitigation:** The skill names this contract in the `census_vrm` section and grades it in this set's evals

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`census_glb_rigpack`
- file:references/ground-truth.md
- skill:§`census_gltf_geometry`
- skill:§`census_vrm`
- skill:§`inspect_fbx_binary`
- skill:§`inspect_gltf_model`
- skill:§`verify_vrm_humanoid`

## Skill Output:

**Output Type(s):** Tool envelopes (JSON): findings, coverage, and status per call, Manifests for the family's write-side verbs, where the family has them

**Output Format:** Tool envelopes (JSON); refusals, coverage, and named gaps cited from the envelope fields named in the skill

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-meshes__census-glb-rigpack__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-meshes__census-gltf-geometry__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-meshes__fbx-magic-contract__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-meshes__vrm-licence-default__generic |

## Skill Version: sha256:cb42f78f24a5 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
