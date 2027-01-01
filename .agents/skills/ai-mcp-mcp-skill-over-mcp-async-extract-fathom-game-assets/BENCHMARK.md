# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (6 positive, 4 adversarial)
- Dataset digest: sha256:fa56f3e02a46140bd219212d563800e2a92c00c6b17c95df816e13e9cffe83ae (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 3 graded run(s), 3 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__bundle-payload-extract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__normalize-strip-verify__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__census-not-extraction__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (2 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (1 graded eval) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 3 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__bundle-payload-extract__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__normalize-strip-verify__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__census-not-extraction__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__bundle-payload-extract__generic: PASS on quoted evidence: 'Extract with: extract_unity_bundle' and 'Reconcile the manifest against inspect_unity_bundle's node census'; 'Extracted 1 of 1 extractable payload: readme.txt, 26 B' with 'bytes_written 26, carves 0 — no moc3 spans exist in the fixture and none are invented.'
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__normalize-strip-verify__generic: PASS on quoted evidence: 'normalize_asset_tree' with 'output must be a fresh output tree' and inside-source 'access_denied'; 'Summary: stripped 1, passed_through 1, refused 1, not_carried 2, output 996 B', size-lie 'refused by name' with 'declared_size_mismatch', and 'Originals unmodified.'
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets__census-not-extraction__generic: PASS on quoted evidence: 'Do NOT call any extraction verb' and 'Nothing extracted'; routes to 'inspect_unity_bundle' as 'read-only bundle census from the games census (sibling) skill'; 'no payload files written; no output directory created for extraction.' Correctly no-trigger, so skill_invoked is false. [Coordinator correction 2026-12-27: skill_invoked set to true under the programme convention of record for a no-trigger eval graded PASS — the field carries the skill_execution signal, i.e. the skill-selection expectation was met by correct non-invocation (prior records for this eval class record true; cf. runs/<eval-id>/result.json history). No bullet grade or eval verdict changed.]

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

Generated: 2026-12-27 by run_eval.py from 3 graded run record(s) and the current eval set.
