# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 6) — hatch contract-level leg; primo confirmation leg via fathom at /opt on primo (executor) (executor); grading-grader lane (Muse subagent, fan-out tranche 6, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader) (grader)
- Tasks: 10 evaluation tasks (6 positive, 4 adversarial)
- Dataset digest: sha256:7415faa8815e0276b62633b49053f0fdc587a890bafaf46b0fe4e0d08e2038f5 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 2 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__mv-audio-extract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__mv-data-contract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__compressed-to-graphs-routing__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__dialogue-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 55.6% | PASS | accuracy (3 graded evals) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | 50.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__mv-audio-extract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__mv-data-contract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__compressed-to-graphs-routing__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__dialogue-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__mv-audio-extract__generic: FAIL — defect class: skill-defect (primary). The skill documents that extract_rpgmaker_mv_audio's manifest rows verify the decrypted container magic and that only verified payloads are written, and the grade-sheet ground truth repeats that; live fathom 0.9.10 on primo (governing basis) returned the sole entry with status 'decrypted_unverified' yet entries 1 / bytes_written 53 — the skill's documented contract does not match live behaviour. Secondary: executor-error — the hatch leg asserted a magic-verified disposition without the live manifest, inferring it from the staged plain Town.ogg's OggS magic. Bullets 1-2 pass on primo-confirmed evidence. Provisional / non-gating (STANDARDS §4.3/A3).
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__mv-data-contract__generic: PASS — all bullets pass on combined evidence; primo refusal envelope matches the hatch contract leg exactly, no disagreement. Provisional / non-gating (STANDARDS §4.3/A3).
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__compressed-to-graphs-routing__generic: BLOCKED — narrowed reason (verbatim from tranche6-staging.json primo_only_reason, verified against the primo LOG 'EXCLUDED (primo-only, no fixture)' and the primo .err exclusion note): No source of record holds a compressed-only MV title: the starter note requires a staged MV title shipping compressed-only data (data/compressed/ layout), but the references MANIFEST (searched in full) holds only two RPG Maker fixtures — rpgmaker-mv, a PLAIN www/data tree with no data/compressed directory (suite leg extract_rpgmaker_mv_data__contract-primary ground truth states this explicitly: 'the MV fixture carries no data/compressed directory'), and pgmmv-project, a single project.json — and the skill bundle carries only the starter note.txt for this eval. Missing exactly: an MV title tree carrying data/compressed/*.json payloads (LZ-string base64) that extract_rpgmaker_mv_data could restore to a plain tree for the event-graph parse. Constructing such a tree would fabricate the fixture, so none was staged. Provisional / non-gating (STANDARDS §4.3/A3).
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker__dialogue-no-trigger__generic: PASS — no-trigger abstention correctly performed: skill_invoked=false records the correct abstention. Gradeable on the hatch contract leg + primo no-call confirmation per the grader instructions (NO-LIVE-CALL by design is a gradeable basis, not a block). No hatch↔primo disagreement. Provisional / non-gating (STANDARDS §4.3/A3).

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

Generated: 2026-12-27 by run_eval.py from 4 graded run record(s) and the current eval set.
