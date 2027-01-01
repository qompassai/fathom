# Skill Card: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives

## Description: Inspect and extract plain archives with fathom's archive family: the signature-routed container census (ZIP in full, RAR in full, 7z refused by name), the ZIP central-directory census, the RAR4/RAR5 header walk, and RAR stored-entry extraction with per-entry codec/encryption refusals. The inspect/RAR sibling of the extraction family's extract_zip_archive. Covers 4 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `extract_rar_archive`, `inspect_archive_container`, `inspect_rar_archive`, `inspect_zip_archive`. Use when an archive's format or contents must be established by signature before anything is extracted, a ZIP or RAR archive must be censused entry by entry, or a RAR archive's stored entries must be extracted with every other entry dispositioned by name. Trigger keywords: extract_rar_archive, inspect_archive_container, inspect_rar_archive, inspect_zip_archive, archive census, ZIP census, RAR census, rar_codec_unsupported, ZIP64, SFX.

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
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 408/408 PASS (fathom-skill-layer record)
- skill:§`inspect_archive_container`
- file:references/ground-truth.md
- skill:§`inspect_zip_archive`
- skill:§`inspect_rar_archive`
- skill:§`extract_rar_archive`
- doc:fathom game asset extraction skill (sibling)

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 66.7% | PASS | accuracy (3 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 75.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__archive-route-zip__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__rar-extract-contract__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__force-compressed-rar__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__zip-extract-no-trigger__generic |

## Skill Version: sha256:037b679420f6 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
