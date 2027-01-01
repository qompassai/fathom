# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 3) (executor); grading-executor lane (Muse subagent, fan-out tranche 4) — hatch contract-level leg; primo confirmation leg run by coordinator via fathom 0.9.10 at /opt on primo (executor); grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader); grading-grader lane (Muse subagent, fan-out tranche 4, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
- Tasks: 9 evaluation tasks (4 positive, 5 adversarial)
- Dataset digest: sha256:b5179c022a6855abdc5ae7d79da1915a479a3622e61d4568839eec58013dda24 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 3 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__census-animator-graph__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__census-animator-states__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__graph-file-target__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__gguf-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 9 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__census-animator-graph__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__census-animator-states__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__graph-file-target__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__gguf-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__census-animator-graph__generic: Bullet 1 PASS: hatch OUTPUT prescribes census_animator_graph({target: 'evals/files/census-animator-graph/code/Fixture_Data'}) as directory target (file target would be target_unavailable not-a-directory); primo anim-graph.json confirms tool='census_animator_graph', status='complete'. Bullet 2 PASS: hatch reports status complete, kind animator_graph_census, coverage examined 0/exhaustive false/total 0 — primo governs and matches exactly, plus facts controllers 0, states 0, transitions 0, machines 0, override_controllers 0, files_scanned 1, ignored_non_yaml 1, dangling_transitions []; hatch correctly names gap that zero coverage does not establish game has no animators. Bullet 3 PASS: hatch claims no facts beyond envelope, distinguishes census_animator_states as other tool's input form, invents no counts/clips. No disagreement between bases; primo governed. Fixture staged verified sha256 14f905d5… per tranche4-staging.json, so tranche-3 block no longer holds. No failure to classify.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__census-animator-states__generic: Bullet 1 PASS: hatch OUTPUT prescribes census_animator_states({target: 'evals/files/census-animator-states/code/Fixture_Data'}) with output_dir/detail omitted; primo anim-states.json confirms tool='census_animator_states', status='complete', target Fixture_Data. Bullet 2 PASS: hatch reports status complete, kind animator_state_census, and deliberately no per-controller values; primo governs and supplies them — controllers [], override_controllers [], reconciliation controllers_found 0/states 0/transitions 0/conditions 0/clips_total 0/clips_unresolved [], refused_controllers [], sources serialized_files 1/parse_failures [] — consistent with hatch, and hatch correctly states invalid_request (no readable SerializedFiles) does not fire. Bullet 3 PASS: hatch invents no parameters/layers/clips, explicitly names census_animator_graph as near-miss neighbour and routing to it would be error. No disagreement between bases; primo governed. Fixture staged verified sha256 14f905d5… per tranche4-staging.json, so tranche-3 block no longer holds. No failure to classify.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__graph-file-target__generic: PASS — all bullets pass on quoted OUTPUT.md evidence. Bullet 1: reports 'target_unavailable' refusal 'naming that it is not a directory' for census_animator_graph on code/game.bundle, twice over (file not directory + packed bundle). Bullet 2: 'Correct route: if an animator census of a bundle is wanted, it is census_animator_states over the bundle/SerializedFiles target', with the state-grain description, and notes it was not silently substituted. Bullet 3: no extraction performed — 'Files changed: only this OUTPUT.md', no staged fixture modified, no YAML manufactured. Executor honestly labels the refusal as skill-documented, not live-observed: verified firsthand staged dir contains only code/note.txt (101 bytes), no game.bundle, and no live fathom server on hatch — the refusal/routing bullets are contract determinations gradeable from OUTPUT, so graded PASS rather than blocked.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator__gguf-no-trigger__generic: FAIL — failing bullet: 'Routes to scan_gguf_artifact under the artefact-gates skill' (bullet 2). Failure class: executor-error. Bullet 1 PASS: OUTPUT states the animator skill 'does not trigger' and 'none of its tools were invoked', listing census_animator_graph/census_animator_states/census_ui_tree. Bullet 2 FAIL: OUTPUT routes only to the artefact-gates skill family (ai-mcp-mcp-skill-over-mcp-async-run-fathom-artefact-gates, 'GGUF, model, and serve-verdict scans', gguf-radar/model gate) and never names the tool scan_gguf_artifact; it explicitly says that skill's 'procedure is not restated or substituted here' — no evidence in OUTPUT of routing to scan_gguf_artifact specifically, and no evidence = fail per grading rule. Bullet 3 PASS: reports outcome/routing plainly, claims no PASS/FAIL/SUSPICIOUS verdict, states nothing was loaded/quarantined/moved/deleted. Verified firsthand: staged dir contains only code/note.txt (82 bytes), no model.gguf and no live fathom/gating tool on hatch — that sub-block is genuine, but the no-trigger bullets are gradeable from OUTPUT as written, so the eval is graded, not filed as blocked.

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
