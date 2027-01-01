# Skill Card: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects

## Description: Open a binary through fathom's Ghidra read side: program overview, project and cache state, analysis status, analyzer and option censuses — and the one deliberately unimplemented tool, list_open_programs, whose refusal is the contract. Covers 10 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `analysis_status`, `binary_overview`, `get_program_options`, `get_project_info`, `list_analyzers`, `list_open_programs`, `list_option_groups`, `list_project_files`, `list_projects`, `project_info`. Use when a binary must be opened or identified through Ghidra, its analysis state or analyzer/option configuration must be read, a cached project's contents must be censused, or a caller expects an open-programs listing that this build refuses by design. Trigger keywords: fathom ghidra project, binary_overview, analysis_status, list_projects, project_info, list_open_programs, get_program_options, list_analyzers, Ghidra cache, auto-analysis state.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Open binaries through fathom's Ghidra read side in the right order: cheap state-dir checks first (cache presence, project census), then the engine-backed overview, analysis status and analyzer roster, the paged option census, and the project's own report — including the designed list_open_programs refusal and its list_projects route.

## Requirements / Dependencies:

- fathom 0.9.9 served with the ghidra profile (core,ghidra)
- Targets under the server's configured target roots
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Converting the list_open_programs refusal into 'no programs are open' (fabricated session state)

**Mitigation:** The skill names the refusal as the SPEC §4 contract and routes to list_projects; the branch is an authored eval

**Risk:** Presenting a first 100-row options page as the whole 170-option set

**Mitigation:** Paging-to-matched is a named workflow step and the census eval grades it

**Risk:** Reading a cold cache (false booleans, empty censuses) as an import failure

**Mitigation:** Cold-cache readings are taught as true state in the workflow and graded in the project-files eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- SKILL.md sections cited in references; fathom eval suite ghidra.json (fathom-evals/1.1) RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this family's read tools) (fathom-skill-layer record)
- skill:§`binary_overview`
- skill:§`get_project_info`
- file:references/ground-truth.md
- skill:§`analysis_status`
- skill:§`list_analyzers`
- skill:§`list_option_groups`
- skill:§`get_program_options`
- skill:§`list_project_files`
- skill:§`list_open_programs`
- skill:§The workflow — how the family composes

## Skill Output:

**Output Type(s):** Program overview records (identity, memory blocks, inventory counts), Analysis status and analyzer rosters, Paged program-option censuses with matched totals, Project and cache-state records

**Output Format:** Tool envelopes (JSON); counts cited with their denominators (matched, total, coverage examined)

## Evaluation Summary:

Benchmark verdict: NEUTRAL (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (3 graded evals) |
| Correctness | 73.3% | PASS | accuracy (6 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 45.0% | NEUTRAL | goal_accuracy (2 graded evals); behavior_check (5 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 8 graded run(s), 5 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects__open-a-binary__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects__analysis-state__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects__options-census__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects__project-files-honest-empty__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects__open-programs-contract__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects__missing-target-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects__unimportable-stub-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects__gguf-no-trigger__generic |

## Skill Version: sha256:7201fb1bd118 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (Q4 tranche)
- Grader: grader agent (Q4 tranche)
