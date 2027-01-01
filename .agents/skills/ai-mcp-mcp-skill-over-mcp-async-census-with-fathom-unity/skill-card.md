# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity

## Description: Census the Unity artefacts the first games tranche did not reach: an Addressables catalog's address map, one IL2CPP global-metadata.dat's header and section table, the typetree-independent MonoBehaviour census of a *_Data directory and its expansion into named field values, and the AnimationClip census of every SerializedFile under a Unity data directory. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_addressables`, `census_il2cpp_metadata`, `census_unity_monobehaviours`, `census_unityfs_clips`, `expand_unity_monobehaviours`. Use when a Unity title's Addressables catalog, IL2CPP metadata, MonoBehaviour population (headers or expanded field values), or AnimationClip population must be censused — after the games census has fingerprinted the title and located its *_Data directories. Trigger keywords: census_addressables, census_il2cpp_metadata, census_unity_monobehaviours, census_unityfs_clips, expand_unity_monobehaviours, Addressables catalog, global-metadata.dat, IL2CPP metadata census, MonoBehaviour census, MonoBehaviour expansion, UnityFS clips, AnimationClip census.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Census a Unity title's deep structures with fathom: an Addressables catalog's address map, one IL2CPP global-metadata.dat's header and section table, the typetree-independent MonoBehaviour census of a *_Data directory and its expansion into named field values, and the AnimationClip census of every SerializedFile under a data directory — census before expansion, identities before field values.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets under the server's configured target roots
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Claiming the Addressables or IL2CPP-metadata happy paths as proven when the run proved only their refusal contracts (no fixtures exist)

**Mitigation:** Both tools' sections, the ground truth, and their evals state the contract-only status plainly

**Risk:** Citing MonoBehaviour payload byte counts as decoded field values

**Mitigation:** The census/expansion split is named in both tool sections and graded in the census eval

**Risk:** Selecting one clip by a bare path_id shared across files

**Mitigation:** The ambiguity refusal is the authored branch eval for census_unityfs_clips

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`census_unity_monobehaviours`
- file:references/ground-truth.md
- skill:§`census_unityfs_clips`
- file:references/live-schema.md
- skill:§`expand_unity_monobehaviours`
- skill:§`census_addressables`
- skill:§`census_il2cpp_metadata`
- doc:fathom protected Unity skill (sibling)

## Skill Output:

**Output Type(s):** Addressables address maps (catalog-derived), IL2CPP metadata header/section censuses with in-document cross-checks, MonoBehaviour censuses (counts by script class, named anomalies), MonoBehaviour expansions (per-object value digests, not_recovered classes), AnimationClip coverage ledgers

**Output Format:** Tool envelopes (JSON); counts cited with their evidence (catalog form, metadata version, coverage ledger)

## Evaluation Summary:

Benchmark verdict: FAIL (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 88.9% | PASS | accuracy (3 graded evals) |
| Discoverability | 0.0% | FAIL | skill_execution (1 graded eval) |
| Effectiveness | 88.9% (partial) | PASS | goal_accuracy N/A (no graded eval declares this signal); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__clips-census__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__addressables-missing-catalog__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__ambiguous-path-id__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__media-extract-no-trigger__generic |

## Skill Version: sha256:78142e19110e (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 3)
- Executor: grading-executor lane (Muse subagent, fan-out tranche 4) — hatch contract-level leg; primo confirmation leg run by coordinator via fathom 0.9.10 at /opt on primo
- Grader: grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 4, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level
