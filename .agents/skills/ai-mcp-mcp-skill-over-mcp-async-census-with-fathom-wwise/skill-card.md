# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise

## Description: Census Wwise AKPK packages with fathom's two read-class Wwise tools: the container census (header/table reconciliation, language table, per-bank chunk inventory, wem tables) and the event→sound graph census (HIRC objects, Event Actions, wem resolution, cross-bank references). Covers 2 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_akpk_container`, `census_akpk_event_graph`. Use when a Wwise AKPK package (.pck) must be inventoried — its banks, chunks, languages, and wem tables — or its event→sound graph must be censused to learn which events resolve to which wem media and which references leave the package. Trigger keywords: census_akpk_container, census_akpk_event_graph, Wwise, AKPK, pck, sound bank, HIRC, wem, event graph, BKHD.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Census Wwise AKPK packages at two grains: the container census (header/table reconciliation, language table, per-bank chunk inventory, wem tables with computed offsets) and the event→sound graph census (HIRC Events/Actions expanded to wem ids, sizes, and locations, with cross-bank references named) — identification by AKPK magic, never by extension, and nothing decoded or played.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets under the server's configured target roots
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Trusting a .pck filename over the AKPK magic

**Mitigation:** Magic-first identification is stated in both sections; the extension-trust branch is an authored adversarial eval

**Risk:** Claiming a package census or event graph the suite never exercised (no AKPK fixture exists)

**Mitigation:** Both tools are named contract-only in the ground truth and graded as magic-refusal contracts in this set

**Risk:** Treating the census family as an extractor or player for wem media

**Mitigation:** Read-only scope is stated in the workflow; the extract-or-play request is an authored refusal eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9, 408/408 PASS (fathom-skill-layer record)
- skill:§`census_akpk_container`
- file:references/ground-truth.md
- skill:§`census_akpk_event_graph`
- doc:fathom game audio skill (sibling)

## Skill Output:

**Output Type(s):** AKPK container census records (banks, chunks, languages, wem tables), Event→sound graph records (per-bank dispositions, Event Actions, wem resolutions, external_refs, STID tables)

**Output Format:** Tool envelopes (JSON); resolutions cited with their location class (embedded / loose / external / not_in_container)

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (2 graded evals); behavior_check (1 graded eval) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 6 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__akpk-container-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__akpk-graph-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__extension-trust__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__fsb5-no-trigger__generic |

## Skill Version: sha256:27e56715c984 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo
- Grader: grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level
