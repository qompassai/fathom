# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple

## Description: Census Apple-format targets with fathom's apple pack — Mach-O slices and load commands with ObjC/Swift inventories, XML and binary plists, NSKeyedArchiver object graphs — under fail-closed decoders that return partial ok=false findings instead of fabricating structure, and demangle Swift symbol lists per symbol (demangled / unchanged / invalid-with-reason). Covers 2 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_apple_target`, `demangle_swift_symbols`. Use when an Apple artefact (Mach-O binary, plist, NSKeyedArchiver archive, NIB, asset catalog) must be censused before any deeper work, or a list of mangled Swift symbols — harvested from a binary, a crash log, or a census — must be turned into readable declarations with per-symbol honesty. Trigger keywords: census_apple_target, demangle_swift_symbols, Mach-O census, plist projection, NSKeyedArchiver, keyed archive, Swift demangle, $s symbols, _Tt symbols, apple_census summary view.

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
- SKILL.md sections cited in references; fathom eval suite apple.json (fathom-evals/1.1) RUN 2026-12-19, 14/14 PASS (fathom-skill-layer record)
- skill:§`census_apple_target`
- file:references/ground-truth.md
- file:references/live-schema.md
- skill:§`demangle_swift_symbols`

## Skill Output:

**Output Type(s):** [Not yet recorded]

**Output Format:** [Not yet recorded]

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 77.8% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 50.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-macho__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-plist-and-archive__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-fail-closed__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple__census-boundary-refusals__generic |

## Skill Version: sha256:7d65b7c8aa24 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 3)
- Grader: grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3)
