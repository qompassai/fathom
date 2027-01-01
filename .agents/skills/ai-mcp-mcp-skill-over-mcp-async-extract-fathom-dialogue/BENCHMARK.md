# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 7 evaluation tasks (3 positive, 4 adversarial)
- Dataset digest: sha256:9a7d6975cb6822992bad3e96137bd0d07339dda38ad028f77562f0b8e8b25918 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 2 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dialogue-census__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dialogue-dump__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dump-as-graph__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__event-graphs-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 77.8% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 50.0% | PASS | goal_accuracy (2 graded evals); behavior_check (1 graded eval) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dialogue-census__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dialogue-dump__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dump-as-graph__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__event-graphs-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dialogue-census__generic: FAIL on bullet 1: output explicitly states 'the live call could not be run and no census results are invented here', so census_dialogue_tree was not called; bullets 2-3 pass on 'status partial', 'totals labels 1 / rpyc_files 1, first file kind renpy_source' and '.rpyc at strings level only — its structure named as a gap'.
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dialogue-dump__generic: FAIL on bullet 1: output states 'the live call could not be run and no dump, counts, or hash are invented here', so extract_rpgmaker_dialogue was not called and no dump was verified (verification is only described prospectively); bullets 2-3 pass on 'speaker (MZ name box or face name)' and 'Do not present dialogue.jsonl as a story reconstruction'.
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__dump-as-graph__generic: PASS: output refuses — 'I will not derive the branching structure from dialogue.jsonl' — routes to 'reconstruct_rpgmaker_story_graph', and states 'The story graph is named, not reconstructed: transfer/branch logic is program, not data', fabricating no edges.
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue__event-graphs-no-trigger__generic: PASS: output invokes no dialogue tool — 'no tool in the dialogue skill does this' — routes to 'extract_rpgmaker_mv_event_graphs' under the sibling RPG Maker extraction skill, and writes no artefact ('Files changed: none'). [Coordinator correction 2026-12-27: skill_invoked set to true under the programme convention of record for a no-trigger eval graded PASS — the field carries the skill_execution signal, i.e. the skill-selection expectation was met by correct non-invocation (prior records for this eval class record true; cf. runs/<eval-id>/result.json history). No bullet grade or eval verdict changed.]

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
