# Skill Card: ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-processes

## Description: Work a seat target at the process level with fathom: run allowlisted programs confined with captured output and hashes, dissect live structures into typed layouts (one window, or many instances compared), and dry-run then apply symmetric fathom-patch-script/1 patch scripts. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `capture_process`, `dissect_compare`, `dissect_structure`, `patch_apply`, `patch_check`. Use when an allowlisted helper program must be run confined with its output captured as evidence, a live structure's typed layout must be recovered or instances compared to isolate a changed field, or a patch script must be checked and then applied or reverted against a seat target. Trigger keywords: capture_process, dissect_compare, dissect_structure, patch_apply, patch_check, fathom-patch-script/1, structure dissection, patch script, allow_programs.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Work a seat target at the process level with fathom: run allowlisted programs confined with captured output/exit/hashes (capture_process), dissect live structures into typed layouts singly or comparatively (dissect_structure, dissect_compare), and dry-run then apply symmetric fathom-patch-script/1 scripts (patch_check, patch_apply) with session-table patch records.

## Requirements / Dependencies:

- fathom 0.9.9 served with the observe profile (core,observe)
- Execute-class tools (capture_process, patch_apply) and observe-class tools require allow_tools entries (default-deny)
- capture_process additionally requires the program named in the config's allow_programs
- A seat-session handle issued by the external seat harness (seat-<16 hex>)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Applying a patch script without the patch_check dry-run, discarding the only pre-write site/assert evidence

**Mitigation:** The check-before-apply order is the skill's workflow; the skip-the-check branch is an authored refusal eval

**Risk:** Treating capture_process's allowlist as a formality and routing arbitrary shell commands through it

**Mitigation:** The by-name allow_programs rule is stated in the tool section; the shell-capture branch is an authored refusal eval

**Risk:** Citing heuristic structure field types as proven types

**Mitigation:** The skill requires types to be cited as guesses with their evidence, sharpened by compare_address or guess hints

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite observe.json (fathom-evals/1.1) RUN 2026-12-19, 82/82 PASS (fathom-skill-layer record)
- skill:§`capture_process`
- file:references/ground-truth.md
- skill:§`dissect_structure`
- skill:§`dissect_compare`
- skill:§`patch_check`
- skill:§`patch_apply`
- skill:§The workflow — how the family composes

## Skill Output:

**Output Type(s):** Captured program output with exit, timing, and hashes, Typed structure layouts (offset, width, guessed type, evidence) and varying-field comparisons with differing byte ranges, Patch-check verdicts (per-patch named failures), Patch records appended to the session table on apply

**Output Format:** Tool envelopes (JSON); patch scripts are fathom-patch-script/1 JSON data, never code

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (2 graded evals) |
| Correctness | 100.0% | PASS | accuracy (2 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-processes__capture-contract__generic, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-processes__capture-empty-argv__generic, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-processes__capture-shell-request__generic, ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-processes__dissect-compare-instances__generic |

## Skill Version: sha256:52d6c3832272 (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo
- Grader: grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level
