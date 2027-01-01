# Skill Card: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot

## Description: Operate fathom's Godot family end to end: inventory a PCK archive with MD5 cross-checks, extract its MD5-verified files, census the extracted project tree into estate-scene-spec/1 scenes, and read the project's saves, GST2 textures, and audio wrapper resources to typed documents, PNGs, and transcoded audio. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_godot_project`, `decode_godot_save`, `decode_godot_textures`, `extract_godot_pck`, `inspect_godot_pck`, `transcode_godot_audio`. Use when a Godot title must be worked with fathom — its PCK inventoried or extracted, its project tree censused, or its saves, textures, or audio wrappers decoded — as individual legs or as the pack-to-project flow. Trigger keywords: census_godot_project, decode_godot_save, decode_godot_textures, extract_godot_pck, inspect_godot_pck, transcode_godot_audio, Godot PCK, GDPC, project.godot, estate-scene-spec, .ctex, oggvorbisstr, Godot save decode.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Operate fathom's Godot family as the pack-to-project flow: inventory a PCK archive with MD5 cross-checks (encrypted/sparse/unreadable entries as explicit unknowns), extract its MD5-verified files, census the extracted project tree into estate-scene-spec/1 scenes with a full coverage ledger, and decode the project's saves to typed JSON, its GST2 textures to PNG, and its audio wrappers to Ogg/WAV — nothing executed at any leg.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Observe-class tools require allow_tools entries (default-deny)
- Targets and output directories under the server's configured target roots
- The 64-hex script encryption key for encrypted PCK entries (otherwise they remain explicit unknowns)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Extracting a PCK entry whose content fails its directory MD5

**Mitigation:** The MD5-before-write gate is named in the tool section and graded as an authored adversarial eval

**Risk:** Claiming the PCK happy paths or the texture decode-positive path as proven (no GDPC fixture exists; the ctex run accounted zero textures)

**Mitigation:** Contract-only and honest-zero statuses are stated in the tool sections, the ground truth, and the evals

**Risk:** Running the Godot project to shortcut the census

**Mitigation:** The parse-only / executes-nothing contract is named in the skill and graded as an authored refusal eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`inspect_godot_pck`
- file:references/ground-truth.md
- skill:§`extract_godot_pck`
- skill:§`census_godot_project`
- file:references/live-schema.md
- skill:§`decode_godot_save`
- skill:§`decode_godot_textures`
- skill:§`transcode_godot_audio`
- doc:fathom games census skill (sibling)

## Skill Output:

**Output Type(s):** PCK inventories (entries, content hashes, MD5 cross-checks, explicit unknowns), Extracted project trees with manifests, Project censuses (configuration surface, node trees, script inventory, estate-scene-spec/1 scenes), Typed JSON save/resource documents, PNG textures and transcoded Ogg/WAV audio, each with a manifest

**Output Format:** Tool envelopes (JSON) plus files under a target root, each leg with its manifest or coverage ledger

## Evaluation Summary:

Benchmark verdict: FAIL (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 88.9% | PASS | accuracy (3 graded evals) |
| Discoverability | 0.0% | FAIL | skill_execution (1 graded eval) |
| Effectiveness | 91.7% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__pck-extract-contract__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__audio-transcode__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__encrypted-unknowns-branch__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot__unity-bundle-no-trigger__generic |

## Skill Version: sha256:3944e426f348 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, pilot)
- Grader: grading-grader lane (Muse subagent, pilot) — provisional, no human-agreement figure on record (STANDARDS §4.3)
