# Skill Card: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-system4

## Description: Inspect AliceSoft System4 artefacts with fathom: the .afa archive census (encrypted index reported as such, signature carve of plain data), the .ain scenario census (section tiling, MSG layer state), and the EX data-table census (HEAD/DATA tiling, grammar counts, content never emitted). Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `inspect_system4_afa`, `inspect_system4_ain`, `inspect_system4_ex`. Use when an AliceSoft System4 title's .afa archive, .ain scenario, or EX data table must be censused — structure, tiling, carve signatures, field families, and counts. Trigger keywords: inspect_system4_afa, inspect_system4_ain, inspect_system4_ex, System4, AliceSoft, AFAH, AIN, AI2, EX HEAD, EXTF.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Inspect AliceSoft System4 artefacts with fathom: the .afa archive census (encrypted index reported as such, signature carve of plain data), the .ain scenario census (section tiling, MSG layer state), and the EX data-table census (HEAD/DATA tiling, grammar counts, content never emitted).

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets and output directories under the server's configured target roots
- Observe/execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** The index region is reported encrypted-not-decoded: entry names/counts from the index are never claimed, because the index was not read.

**Mitigation:** The skill names this contract in the `inspect_system4_afa` section and grades it in this set's evals

**Risk:** A section chain that does not tile exactly refuses the file — a near-tiling AIN is not censused on a best-effort basis.

**Mitigation:** The skill names this contract in the `inspect_system4_ain` section and grades it in this set's evals

**Risk:** A HEAD/DATA walk that does not tile the file refuses it — no partial table census is assembled from the chunks that do parse.

**Mitigation:** The skill names this contract in the `inspect_system4_ex` section and grades it in this set's evals

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`inspect_system4_afa`
- file:references/ground-truth.md
- skill:§`inspect_system4_ain`
- skill:§`inspect_system4_ex`
- skill:§`inspect_xp3_archive`

## Skill Output:

**Output Type(s):** Tool envelopes (JSON): findings, coverage, and status per call, Manifests for the family's write-side verbs, where the family has them

**Output Format:** Tool envelopes (JSON); refusals, coverage, and named gaps cited from the envelope fields named in the skill

## Evaluation Summary:

Benchmark verdict: UNBENCHMARKED (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | N/A | N/A | accuracy N/A (no graded eval declares this signal) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | N/A | N/A | goal_accuracy N/A (no graded eval declares this signal); behavior_check N/A (no graded eval declares this signal) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | FAILED | validate_evals.py: 8 evals, 6 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED WITH OBSERVATIONS | tier2_checks (validate_evals.tier2_checks): 3 findings |
| 3 | Graded runs scored from result records against grade sheets | NOT RUN | no result records under /home/hatch/workspace/skill-evals-20261219/runs |

## Skill Version: sha256:de48a9c90792 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

None yet — UNBENCHMARKED
