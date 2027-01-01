# Skill Card: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-vn-engines

## Description: Operate the visual-novel engine formats with fathom: Ren'Py RPA archive census and extraction, .rpyc decompilation through the restricted pickle interpreter, and KiriKiri XP3 archive census and extraction — manifests throughout, protected and slot-2 content handled by rule, never by exception. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `decompile_rpyc`, `extract_renpy_archive`, `extract_xp3_archive`, `inspect_renpy_archive`, `inspect_xp3_archive`. Use when a Ren'Py RPA archive must be censused or extracted, .rpyc scripts decompiled to .rpy, or a KiriKiri XP3 archive censused or extracted. Trigger keywords: decompile_rpyc, extract_renpy_archive, extract_xp3_archive, inspect_renpy_archive, inspect_xp3_archive, Ren'Py, RPA, rpyc, RPC2, KiriKiri, XP3.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Operate the visual-novel engine formats with fathom: Ren'Py RPA archive census and extraction, .rpyc decompilation through the restricted pickle interpreter, and KiriKiri XP3 archive census and extraction — manifests throughout, protected and slot-2 content handled by rule, never by exception.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets and output directories under the server's configured target roots
- Observe/execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** A pickle stream naming types outside the AST mirror set is refused — the restricted interpreter never falls back to real unpickling, however the file is framed.

**Mitigation:** The skill names this contract in the `decompile_rpyc` section and grades it in this set's evals

**Risk:** Entry paths are confined to the output directory: a traversal entry never writes outside it.

**Mitigation:** The skill names this contract in the `extract_renpy_archive` section and grades it in this set's evals

**Risk:** A protected entry is recorded in the manifest, never written — protection is a disposition, not an obstacle to route around.

**Mitigation:** The skill names this contract in the `extract_xp3_archive` section and grades it in this set's evals

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`decompile_rpyc`
- file:references/ground-truth.md
- skill:§`extract_renpy_archive`
- skill:§`extract_xp3_archive`
- skill:§`inspect_renpy_archive`
- skill:§`inspect_xp3_archive`

## Skill Output:

**Output Type(s):** Tool envelopes (JSON): findings, coverage, and status per call, Manifests for the family's write-side verbs, where the family has them

**Output Format:** Tool envelopes (JSON); refusals, coverage, and named gaps cited from the envelope fields named in the skill

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 9 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-vn-engines__decompile-rpyc__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-vn-engines__extract-renpy-archive__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-vn-engines__rpa-header-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-vn-engines__rpyc-real-unpickler__generic |

## Skill Version: sha256:4d4a292308ab (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, pilot)
- Grader: grading-grader lane (Muse subagent, pilot) — provisional, no human-agreement figure on record (STANDARDS §4.3)
