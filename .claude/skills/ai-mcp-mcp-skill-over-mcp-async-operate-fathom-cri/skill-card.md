# Skill Card: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri

## Description: Operate fathom's CRI Middleware family: census and extract CRI Atom ACB cue sheets (@UTF tables, AFS2 wave archive), census CRI Sofdec USM containers (chunk walk, stream codecs, encrypted-payload naming), demux USM elementary streams verbatim, and repair USM VP9 streams into IVF. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_cri_acb`, `census_cri_usm`, `demux_cri_usm`, `extract_cri_acb`, `repair_cri_usm_vp9`. Use when a CRI Atom ACB cue sheet must be censused or its AFS2 streams extracted, a Sofdec USM container must be censused or demuxed, or a USM's VP9 streams must be repaired into IVF. Trigger keywords: census_cri_acb, census_cri_usm, demux_cri_usm, extract_cri_acb, repair_cri_usm_vp9, CRI, ACB, AFS2, USM, Sofdec, CRID, @UTF, VP9 repair, HCA.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Operate CRI Middleware containers: census and extract Atom ACB cue sheets (@UTF cue/waveform tables, AFS2 streams verbatim), census Sofdec USM containers (chunk walk, stream codecs, encrypted payloads named), demux USM elementary streams verbatim, and repair USM VP9 streams into IVF with per-stream manifest accounting.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Observe-class tools require allow_tools entries (default-deny)
- Targets and output directories under the server's configured target roots
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Presenting verbatim HCA/Sofdec Prime streams as playable or decoded media

**Mitigation:** The verbatim boundary is stated per tool; the demuxed-means-playable branch is an authored adversarial eval

**Risk:** Attempting decryption of a payload the census names encrypted/obfuscated

**Mitigation:** No-decryption is the family's stated boundary; the decrypt request is an authored refusal eval

**Risk:** Claiming CRI happy paths the suite never exercised (no @UTF/CRID fixture exists)

**Mitigation:** All five tools are named contract-only in the ground truth and graded as refusal contracts in this set

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 408/408 PASS (fathom-skill-layer record)
- skill:§`census_cri_acb`
- file:references/ground-truth.md
- skill:§`extract_cri_acb`
- skill:§`census_cri_usm`
- skill:§`demux_cri_usm`
- skill:§`repair_cri_usm_vp9`
- doc:fathom game audio skill (sibling)

## Skill Output:

**Output Type(s):** ACB census records (@UTF cue/waveform tables, AFS2 inventory), Verbatim AFS2/USM elementary streams with manifests, Repaired VP9 IVF files with per-stream repair manifests

**Output Format:** Tool envelopes (JSON) plus stream files under a target root, each with its manifest; verbatim streams are never reported as decoded media

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__acb-census-contract__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__acb-extract-contract__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__demuxed-means-playable__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri__fsb5-census-no-trigger__generic |

## Skill Version: sha256:cd0e3fbc8adc (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, pilot)
- Grader: grading-grader lane (Muse subagent, pilot) — provisional, no human-agreement figure on record (STANDARDS §4.3)
