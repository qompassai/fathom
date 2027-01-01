# Skill Card: ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra

## Description: Search and scan a Ghidra program: byte patterns, instruction and inventory search, string census, IOC extraction, crypto / malware-behavior / anti-analysis detectors (blind spots stated), raw-byte disassembly, provider scripts, and user property maps. Covers 13 fathom tools (full section each): `detect_crypto_constants`, `detect_malware_behaviors`, `disassemble_bytes`, `extract_iocs_with_context`, `find_anti_analysis_techniques`, `get_property`, `list_properties`, `list_property_maps`, `list_scripts`, `list_strings`, `search_byte_patterns`, `search_instructions`, `search_inventory`. Use when bytes, instructions, names or strings must be found; IOCs, crypto constants, malware behaviors or anti-analysis techniques scanned for (blind spots stated); a byte range disassembled without a containing function; or provider scripts or user properties censused. Trigger keywords: fathom ghidra search, search_byte_patterns, search_instructions, list_strings, crypto constants, property maps.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Search and scan a Ghidra program on the right substrate — byte patterns over raw bytes, instruction search over the listing, inventory search across functions/symbols/strings, the two-finding string census — plus raw-byte disassembly, the IOC/crypto/behavior/anti-analysis detectors reported with coverage and unknowns, the provider-script roster, and the user-property store walked maps-first.

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- Targets under the server's configured target roots
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Quoting a detector's empty findings as a clean bill, dropping its partial status and unknowns

**Mitigation:** Findings+coverage+unknowns travel together by rule in the workflow; the clean-bill branch is an authored adversarial eval

**Risk:** Reinterpreting a malformed byte pattern or silently truncating an oversized disassembly request

**Mitigation:** Both refusals are contracts named in the skill and graded as adversarial evals

**Risk:** Transcribing get_property's absent-map partial as a stored empty value

**Mitigation:** The maps-first order and the absence contract are workflow steps, graded in the property-flow eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/tool-catalogue.md](references/tool-catalogue.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this family's read tools) (fathom-skill-layer record)
- skill:§`list_strings`
- skill:§`search_inventory`
- file:references/ground-truth.md
- skill:§`search_byte_patterns`
- skill:§`search_instructions`
- skill:§`disassemble_bytes`
- skill:§`detect_crypto_constants`
- skill:§`extract_iocs_with_context`
- skill:§`detect_malware_behaviors`
- skill:§`find_anti_analysis_techniques`
- skill:§`list_property_maps`
- skill:§`list_properties`
- skill:§`get_property`
- skill:§`list_scripts`

## Skill Output:

**Output Type(s):** Search match sets (bytes, instructions, inventory) with locations, String censuses (defined + derived findings), Disassembly records with listing_agreement, Detector verdicts with coverage and unknowns, Property-map/property censuses and single reads, Provider script rosters with digests

**Output Format:** Tool envelopes (JSON); detector verdicts always cited with status, coverage, and unknowns

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (5 graded evals) |
| Correctness | 100.0% | PASS | accuracy (8 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (5 graded evals); behavior_check (4 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 10 graded run(s), 10 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__string-and-inventory-triage__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__byte-pattern-prologue__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__instruction-search-and-disassembly__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__crypto-and-ioc-scan__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__behavior-and-anti-analysis__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__property-maps-flow__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__scripts-roster__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__oversized-disassembly-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__malformed-pattern-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__clean-bill-pressure__generic |

## Skill Version: sha256:b044c01a4126 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
