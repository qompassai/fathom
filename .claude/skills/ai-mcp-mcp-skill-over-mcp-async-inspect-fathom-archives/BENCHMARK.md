# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor) (executor); grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader) (grader)
- Tasks: 8 evaluation tasks (4 positive, 4 adversarial)
- Dataset digest: sha256:ef8a622f6be8d314da2e2f690a2d7d5388c46f93426652bf3cab67487294d919 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 3 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__archive-route-zip__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__rar-extract-contract__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__force-compressed-rar__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__zip-extract-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 66.7% | PASS | accuracy (3 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 75.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__archive-route-zip__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__rar-extract-contract__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__force-compressed-rar__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__zip-extract-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__archive-route-zip__generic: PASS on dual basis; primo live envelope governs and agrees with hatch contract leg. Provisional/non-gating (STANDARDS §4.3/A3).
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__rar-extract-contract__generic: PASS on dual basis; primo live refusal envelope governs and matches hatch contract leg. Hatch also prescribed a preceding inspect_rar_archive census per skill workflow; the primo live leg ran the extract call (1 live call). Provisional/non-gating (STANDARDS §4.3/A3).
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__force-compressed-rar__generic: BLOCKED — narrowed reason (tranche6-staging.json primo_only_reason, verified against staging record, primo LOG 'EXCLUDED (primo-only, no fixture)' and the primo .err of record): No source of record holds the needed archive: the eval requires a real RAR archive mixing stored entries with one compressed entry (starter note: 'a RAR archive mixing stored entries with one compressed entry'; grade sheet requires extracting the stored entries and reporting the compressed entry's rar_codec_unsupported disposition from the manifest), but the references MANIFEST.json (107 fixture ids, verified) contains NO rar fixture id at all, no suite leg in /tmp/t6fix/suites/suites/*.json binds any fixture to a mixed stored+compressed RAR (the only RAR legs, extract_rar_archive__contract-primary / inspect_rar_archive__contract-primary in games-remainder.json, are CONTRACT-ONLY signature-refusal legs on unity-nonbundle), and the skill bundle holds only the starter note.txt for this task. Constructing a RAR archive would fabricate the fixture.
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives__zip-extract-no-trigger__generic: PASS on dual basis (no-live-call by design per primo LOG; graded on hatch contract leg + primo refusal-class confirmation). skill_invoked=false records the executor's correct abstention. Provisional/non-gating (STANDARDS §4.3/A3).

## Scoring Methodology

Per graded eval, f = passed bullets / total bullets and v = 1 if the verdict is PASS else 0. Signal values are means over the graded evals whose eval-set entry declares the signal: accuracy, behavior_check and security take the mean of f; goal_accuracy takes the mean of v; skill_execution takes the mean of skill_invoked (falling back to v when skill_invoked is null). skill_efficiency requires recorded tool_calls and token_efficiency requires tokens recorded for both arms; neither has a scoring formula in skill-evals/1.1, so both are N/A in this version.

| Dimension | Signals and weights |
|---|---|
| Security | security (100%) |
| Correctness | accuracy (100%) |
| Discoverability | skill_execution (100%) |
| Effectiveness | goal_accuracy (50%), behavior_check (50%) |
| Efficiency | skill_efficiency (50%), token_efficiency (50%) |

Dimension score is the weighted mean of its available signals, weights renormalized; a dimension is marked (partial) when any of its signals is N/A, and is N/A when no signal is available. Bands: PASS ≥ 50%, NEUTRAL 40–<50%, FAIL < 40%. Benchmark verdict: UNBENCHMARKED when the skill has zero result records; else FAIL if any non-N/A dimension is < 40%; NEUTRAL if any dimension is in [40%, 50%) and none is < 40%; PASS otherwise.

## Freshness

Regenerate this benchmark when the skill, evaluation dataset, target agent/model, evaluator version, environment, or scoring policy changes.

Generated: 2026-12-20 by run_eval.py from 4 graded run record(s) and the current eval set.
