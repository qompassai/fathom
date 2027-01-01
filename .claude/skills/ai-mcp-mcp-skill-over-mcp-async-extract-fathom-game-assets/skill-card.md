# Skill Card: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets

## Description: Extract assets from game bundles and archives with fathom's write-side games tools: bundle payload extraction, object-level payload documents, AudioClip extraction and decode, Texture2D decode, CRC-verified ZIP extraction, and the census-driven normalization pre-pass — every outcome a manifest entry, every write confined to the configured roots. Covers 6 fathom tools, each with a full section (call shape, worked example, verification, near-miss neighbours, failure modes). Use when assets must come out of a game title — payloads from a Unity bundle or SerializedFile, object-level documents, decoded audio clips or textures, the files of a ZIP archive, or a whole asset tree normalized so standard loaders can read it. Trigger keywords: extract_unity_bundle, extract_unity_payloads, extract_unity_audio_clips, decode_unity_textures, extract_zip_archive, normalize_asset_tree, bundle extraction, payload extraction, texture decode, zip extraction, asset normalization.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Extract assets from game bundles and archives with manifest discipline: bundle payloads, object-level payload documents, AudioClip extraction/decode, Texture2D per-mip decode, CRC-verified ZIP extraction, and the census-driven normalization pre-pass — every outcome dispositioned in a manifest, every write confined to the configured roots, originals never modified.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Observe-class tools require allow_tools entries (default-deny)
- Targets and output directories under the server's configured target roots
- The games census skill's claims as the verification baseline
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Writing outside the configured roots or into the source tree

**Mitigation:** Both confinement refusals (outside-roots output, inside-source output) are authored refusal evals in this set

**Risk:** Landing unverified or traversal ZIP entries

**Mitigation:** CRC and zip-slip per-entry refusals are authored adversarial evals; bytes_written counts only honest entries

**Risk:** Reading a successes-only manifest as a complete extraction

**Mitigation:** Every tool section requires full disposition accounting against the census claims; the extract-zero payload eval grades the honest zero

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games.json (fathom-evals/1.1) RUN 2026-12-19, twin-run 36/36 PASS (fathom-skill-layer record)
- skill:§`extract_zip_archive`
- file:references/ground-truth.md
- skill:§`extract_unity_bundle`
- skill:§`extract_unity_payloads`
- skill:§`decode_unity_textures`
- skill:§`extract_unity_audio_clips`
- skill:§`normalize_asset_tree`
- doc:fathom games census skill (sibling)

## Skill Output:

**Output Type(s):** Extracted payload files with manifests (every entry dispositioned), Object-level payload documents (PNG, OBJ + skin sidecar, native-class JSON, animation curve documents), Decoded clip WAVs and per-mip texture .rgba files with manifests, Normalized output trees with normalization-manifest.json

**Output Format:** Files under a target root plus the manifest that accounts for every entry (extracted / refused-by-name / not carried)

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (2 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (1 graded eval) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 3 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__bundle-payload-extract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__normalize-strip-verify__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__census-not-extraction__generic |

## Skill Version: sha256:22bf5513d8a8 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
