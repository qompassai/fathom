# Skill Card: ai-mcp-mcp-skill-over-mcp-async-ingest-fathom-video

## Description: Run fathom's media-ingest family: ingest one YouTube video into the digest-bound ingest store, read retained ingests by summary, paged inventory, or frame payload, delete ingests as an operator act, and work the Danbooru leg — screen-gated capture into the danbooru-re quarantine, then hash-re-verified observation of a retained capture. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `capture_danbooru_media`, `delete_video_ingest`, `ingest_youtube_video`, `observe_captured_media`, `read_video_ingest`. Use when a YouTube video must be ingested or a retained ingest read, paged, or deleted, or a Danbooru post must be captured behind its screen gate into quarantine or a retained capture observed. Trigger keywords: ingest_youtube_video, read_video_ingest, delete_video_ingest, capture_danbooru_media, observe_captured_media, video ingest, ingest store, danbooru capture, screen gate, danbooru-re quarantine, media observation.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: [Not yet recorded]

## Requirements / Dependencies:

[Not yet recorded]

**Requires API Key or External Credential:** [Not yet recorded]

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

[Not yet recorded]

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite media.json (fathom-evals/1.1) RUN 2026-12-19, 60/60 PASS (fathom-skill-layer record)
- skill:§`capture_danbooru_media`
- file:references/ground-truth.md
- skill:§`ingest_youtube_video`
- skill:§`read_video_ingest`
- file:references/live-schema.md
- skill:§`observe_captured_media`
- skill:§`delete_video_ingest`
- doc:fathom animation measurement skill (sibling)

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (2 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-ingest-fathom-video__capture-cleared__generic, ai-mcp-mcp-skill-over-mcp-async-ingest-fathom-video__observe-tampered-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-ingest-fathom-video__delete-by-id-confirm__generic, ai-mcp-mcp-skill-over-mcp-async-ingest-fathom-video__guide-not-ingest-read__generic |

## Skill Version: sha256:b99f71bc6f19 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
