# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects

## Description: Census project-shaped artefacts with fathom: one mesh file through the configured Blender backend, a Pixel Game Maker MV project document, a Python application tree, a Tauri v2 ELF's embedded assets, and a single Python artifact (.pyc or PyInstaller archive) in depth. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_blend_file`, `census_pgmmv_project`, `census_python_app`, `census_tauri_assets`, `inspect_python_artifact`. Use when a mesh file must be censused through Blender, a PGMMV project document inventoried, a Python app tree censused, a Tauri binary's embedded assets manifested, or one .pyc / PyInstaller archive read in depth. Trigger keywords: census_blend_file, census_pgmmv_project, census_python_app, census_tauri_assets, inspect_python_artifact, Blender census, Pixel Game Maker MV, AGTK, PGMMV enc, Weakfish, Twofish key derivation, pyc, PyInstaller, Tauri assets.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Census project-shaped artefacts with fathom: one mesh file through the configured Blender backend, a Pixel Game Maker MV project document, a Python application tree, a Tauri v2 ELF's embedded assets, and a single Python artifact (.pyc or PyInstaller archive) in depth.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets and output directories under the server's configured target roots
- Observe/execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** An unconfigured backend refuses configuration_invalid — that is an environment fact, not a verdict on the file; do not report the mesh as unreadable.

**Mitigation:** The skill names this contract in the `census_blend_file` section and grades it in this set's evals

**Risk:** A non-JSON payload, or a document missing an identity list (sceneList / objectList / animationList), is refused by name — no partial project census is assembled from the lists that do exist.

**Mitigation:** The skill names this contract in the `census_pgmmv_project` section and grades it in this set's evals

**Risk:** A .pyc's interpreter version comes from its header magic — an unrecognised magic is reported as such, never mapped to the nearest known version.

**Mitigation:** The skill names this contract in the `census_python_app` section and grades it in this set's evals

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`census_blend_file`
- file:references/ground-truth.md
- skill:§`census_pgmmv_project`
- skill:§`census_python_app`
- skill:§`census_tauri_assets`
- skill:§`inspect_python_artifact`
- skill:§`extract_unity_bundle`
- SKILL.md section cited in references; STATIC-KEY-DERIVATION-20261205.md + re-completeness-audit-20261207 AUDIT.md §1b Correction (folded 2026-12-20)

## Skill Output:

**Output Type(s):** Tool envelopes (JSON): findings, coverage, and status per call, Manifests for the family's write-side verbs, where the family has them

**Output Format:** Tool envelopes (JSON); refusals, coverage, and named gaps cited from the envelope fields named in the skill

## Evaluation Summary:

Benchmark verdict: FAIL (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 66.7% | PASS | accuracy (2 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 33.3% | FAIL | goal_accuracy (1 graded eval); behavior_check (1 graded eval) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 3 graded run(s), 0 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__census-blend-file__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__census-pgmmv-project__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects__projects-extract-no-trigger__generic |

## Skill Version: sha256:271e23d9336b (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
