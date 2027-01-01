# Skill Card: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-protected-unity

## Description: Work Unity's protected formats with fathom: inspect and decode miHoYo mhy1 (.blk) containers by either decoder route, census MPAB1/MPSC1 protected bundles without ever decrypting them, invert the vendor-protected IL2CPP metadata repack, and extract a *_Data directory's media objects with their per-class dispositions. Covers 6 fathom tools, each with a full section (call shape, worked example, verification, near-miss neighbours, failure modes). Use when a Unity title ships protected artefacts — an mhy1 .blk container to inspect or decode, an MPAB1/MPSC1 protected bundle to census, a repacked IL2CPP metadata file to invert — or a *_Data directory's media objects must be extracted with verbatim/disposition discipline. Trigger keywords: decode_mhy1_container, decode_mhy1_payload, decode_protected_metadata, extract_unity_media_objects, inspect_mhy1_container, inspect_protected_bundle, mhy1, .blk, MPAB1, MPSC1, protected bundle, protected metadata, repacked metadata, media object extraction.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Work Unity's protected formats with fathom under protection discipline: inspect mhy1 (.blk) containers and MPAB1/MPSC1 protected bundles without ever decrypting them, decode mhy1 containers by the route whose provenance the record needs (configured ooz or in-process estate Kraken), invert the vendor-protected IL2CPP metadata repack with no partial output on failure, and extract a *_Data directory's media objects with per-class dispositions.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets and output directories under the server's configured target roots
- An operator-configured ooz decoder for decode_mhy1_container and the full inspect_mhy1_container bundle index (decode_mhy1_payload needs nothing external)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Guessing or brute-forcing a protected bundle's key

**Mitigation:** The skill states a missing key is stated per file and never guessed; the key-guessing branch is an authored refusal eval

**Risk:** Claiming mhy1/protected happy paths as proven when the run proved only refusal contracts (no fixtures exist)

**Mitigation:** Four of the six tools carry contract-only status in their sections, the ground truth, and their evals

**Risk:** Salvaging a partial metadata reconstruction after a failed fit stage

**Mitigation:** The no-partial-output contract is named in the tool section and graded as an authored refusal eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`inspect_protected_bundle`
- file:references/ground-truth.md
- skill:§`inspect_mhy1_container`
- skill:§`decode_mhy1_payload`
- skill:§`decode_mhy1_container`
- skill:§`decode_protected_metadata`
- skill:§`extract_unity_media_objects`
- file:references/live-schema.md
- skill:§The workflow — how the family composes
- doc:fathom games census skill (sibling)

## Skill Output:

**Output Type(s):** mhy1 header/index censuses (blocks_match_payload accounting), Decoded mhy1 entry documents (per-block hash or named failure), Protected-bundle censuses (indicators, extents, sidecar join — never plaintext), Reconstructed v29 global-metadata.dat + recovered/synthesized/refused manifest, Media extraction manifests (verbatim streams, curve JSON, census-only textures)

**Output Format:** Tool envelopes (JSON) plus extracted files under a target root, each with its manifest

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-protected-unity__mhy1-decode-routes__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-protected-unity__extract-media-objects__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-protected-unity__texture-pixels-branch__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-protected-unity__census-no-trigger__generic |

## Skill Version: sha256:7ee9b1e3a968 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
