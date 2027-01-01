# Skill Card: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio

## Description: Work a game's audio with fathom's audio family: header-only census of a tree's audio files, measured analysis of one audio file, the FSB5 container census, and the two FSB5 output routes — the native decoder and the stream extractor — whose PCM outputs are proven byte-identical. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_audio_tree`, `analyze_audio_file`, `census_fsb5_container`, `decode_fsb5`, `extract_fsb5_audio`, `census_bink_audio`. Use when a game tree's audio must be inventoried from headers, one audio file's measurements are needed, an FSB5 bank must be censused, or a bank's subsounds must be decoded or extracted to files. Trigger keywords: census_audio_tree, analyze_audio_file, census_fsb5_container, decode_fsb5, extract_fsb5_audio, FSB5, FMOD bank, audio census, WAV measurements, vgmstream branch, census_bink_audio, Bink Audio, ubulk, binka, ueba, MGAUDIO, .mga, mgAudioUnpack.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Work a game's audio from fathom: census a tree's audio files from headers, measure one audio file (derived values, method stated), census an FMOD FSB5 bank per subsound, and take either output route — the deterministic native decode or the raw-stream extraction with its environment-conditioned vgmstream branch — knowing their PCM outputs are proven byte-identical.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets and output directories under the server's configured target roots
- vgmstream-cli only for the extraction family's external-decode branch (allowlisted + installed); the native decoder needs nothing external
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Claiming a vgmstream decode that never ran (the branch is environment-conditioned)

**Mitigation:** The skill makes the manifest's decode_status + external-decode unknown the only evidence of the branch; the extraction eval grades the honest branch record

**Risk:** Quoting measurements for a container or a truncated file (fabricated loudness)

**Mitigation:** The container-routing and partial-honesty contracts are authored adversarial evals in this set

**Risk:** Citing an MP3 cbr_estimate duration as a measured decode

**Mitigation:** Duration basis is a named verification step in the census tool's section and eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games.json (fathom-evals/1.1) RUN 2026-12-19, twin-run 36/36 PASS (fathom-skill-layer record)
- skill:§`census_audio_tree`
- file:references/ground-truth.md
- skill:§`analyze_audio_file`
- skill:§`census_fsb5_container`
- file:references/live-schema.md
- skill:§`decode_fsb5`
- skill:§`extract_fsb5_audio`
- skill:§`census_bink_audio`
- SKILL.md section cited in references; MGA-IDENTIFICATION.md + re-completeness-audit-20261207 AUDIT.md §1b Correction (folded 2026-12-20)
- skill:§MGAUDIO v1 — the identification route for `.mga` files

## Skill Output:

**Output Type(s):** Audio-tree census entries (codec/channels/rate/duration with basis), Single-file analysis findings (header + derived measurements), FSB5 bank censuses (per-bank, per-subsound), Decoded WAV/Ogg files with manifests; extracted streams with per-entry decode_status

**Output Format:** Tool envelopes (JSON) plus decoded/extracted audio files under a target root, each with its manifest

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (2 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 3 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__audio-tree-census__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__bad-magic-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio__bink-bulk-census__generic |

## Skill Version: sha256:5c9c7056157f (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
