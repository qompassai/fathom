# Skill Card: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript

## Description: Analyse JavaScript with fathom's js pack: static analysis of a JS/Electron application (modules, require graph, IPC channels), the built-bundle census (entry points, map pairing, recoverability), ASAR archive inspection and packed-entry extraction with slip-safe skips, source-map v3 parsing with position mapping, embedded-source recovery, and V8-coverage line matching against a static file. Covers 7 fathom tools (full section each). Use when a JS/Electron application's structure or IPC surface must be analysed, a built web bundle censused, an ASAR archive inventoried or its packed entries extracted, a source map parsed, position-mapped or its embedded sources recovered, or runtime coverage matched line by line to a static file. Trigger keywords: analyze_javascript_application, census_js_bundle, extract_asar, inspect_asar, inspect_source_map, match_js_runtime_code, recover_source_map_sources, Electron analysis, IPC channels, bundle census, ASAR, source map, VLQ, V8 coverage.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Analyse JavaScript statically with fathom: a JS/Electron application's modules, require graph, and IPC pairing; a built bundle's inventory, entry points, and source-map pairing with honest recoverability unknowns; ASAR inspection and slip-safe packed extraction; source-map v3 parsing, position mapping, and verbatim embedded-source recovery; and V8-coverage line matching against a static file.

## Requirements / Dependencies:

- fathom 0.9.9 served with the js profile (core,js)
- Targets and extraction output dirs under the server's configured target roots
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Reconstructing a not-recoverable source from mappings and presenting it as recovered

**Mitigation:** The recovery eval grades verbatim-or-not_recoverable; the bundle census's unmapped unknowns carry the same rule

**Risk:** Writing an archive traversal entry outside the output directory (zip-slip class)

**Mitigation:** The slip eval grades the skip, the excluded bytes, and the non-exhaustive coverage report

**Risk:** Citing extract_asar's sandbox-volatile manifest_sha256 across sandboxes

**Mitigation:** The extraction eval grades reconciliation on counts against inspect_asar's inventory, not on that hash

**Risk:** Lining a static file up against another file's coverage

**Mitigation:** The no-matching-script refusal is graded in the match-refusals eval; verdicts require the coverage to name the target

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite js.json (fathom-evals/1.1) RUN 2026-12-19, 32/32 PASS (fathom-skill-layer record)
- skill:§`analyze_javascript_application`
- file:references/ground-truth.md
- skill:§`census_js_bundle`
- skill:§`inspect_asar`
- file:references/live-schema.md
- skill:§`extract_asar`
- skill:§`inspect_source_map`
- skill:§`recover_source_map_sources`
- skill:§`match_js_runtime_code`

## Skill Output:

**Output Type(s):** Application analyses (package, modules, graph, IPC counts), Bundle censuses (inventory, entry points, map pairing, unknowns), ASAR inventories and extraction manifests, Source-map censuses, position mappings, recovered sources with hashes, Runtime line verdicts (executed / not-executed, per-function counts)

**Output Format:** Tool envelopes (JSON) plus extracted ASAR files under a target root with their manifest

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__analyze-electron-app__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__census-bundle__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__asar-slip-and-truncated__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript__map-refusals__generic |

## Skill Version: sha256:19aff8a6c140 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
