# Skill Card: ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker

## Description: Convert an RPG Maker MV holding into runnable builds with fathom's conversion family: the audio transcode that produces the Android route's .rpgmvm tree, the NW.js desktop conversion, the Cordova/Android conversion with its AVD boot discipline, and the screenshot pixel-compare verification of a desktop build against the vendor build. Covers 4 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `convert_mv_android`, `convert_mv_desktop`, `transcode_mv_audio`, `verify_mv_desktop`. Use when an RPG Maker MV holding must become a runnable Linux desktop build or a booting Android build, its encrypted audio must be transcoded for the Android route, or a converted desktop build must be verified against the vendor build before it is called equivalent. Trigger keywords: convert_mv_android, convert_mv_desktop, transcode_mv_audio, verify_mv_desktop, RPG Maker MV conversion, NW.js build, rpgmvm, Android APK conversion, MV verify, build-manifest.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Convert RPG Maker MV holdings into runnable builds and verify them: transcode the holding's encrypted audio into the Android route's .rpgmvm tree, convert to an NW.js Linux desktop build, convert to a Cordova/Android build with seat-confined AVD boot checks, and pixel-verify a desktop conversion against the vendor build (title AE <= 0.1%, first-map AE <= 0.5%).

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Execute-class tools require allow_tools entries (default-deny)
- gradle for the Android conversion; a built NW.js runtime for desktop verification; ffmpeg for the audio transcode
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Claiming a conversion is verified-equivalent without the verify leg

**Mitigation:** The workflow makes verify_mv_desktop a separate named step with AE thresholds; the converted-means-verified branch is an authored adversarial eval

**Risk:** Recording the System.json encryption key in a manifest or report

**Mitigation:** Every section states key-in-memory-only; the key-recording request is an authored refusal eval

**Risk:** Presenting a provider refusal (gradle/runtime absent) as a completed conversion or verdict

**Mitigation:** The contract refusals are the suite-proven behaviour and are graded as positive contract evals in this set

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 408/408 PASS (fathom-skill-layer record)
- skill:§`convert_mv_desktop`
- file:references/ground-truth.md
- skill:§`verify_mv_desktop`
- skill:§`transcode_mv_audio`
- file:references/live-schema.md
- skill:§`convert_mv_android`
- doc:fathom games census skill (sibling)

## Skill Output:

**Output Type(s):** Desktop builds with build-manifest.json (NW.js version + runtime tarball SHA-256), rpgmvm/ audio trees with transcode-manifest.json (per-file SHA-256 + durations, sampled audit), Android seats with android-run-report.json, verify-report.json with AE percentages against the PASS thresholds

**Output Format:** Tool envelopes (JSON) plus the build/report files under a target root; verdicts read from the report files, never from envelope success alone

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
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__audio-transcode__generic, ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__android-convert-contract__generic, ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__android-before-transcode__generic, ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__census-no-trigger__generic |

## Skill Version: sha256:808f91acbcb3 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo
- Grader: grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level
