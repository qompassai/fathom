# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo (executor); grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
- Tasks: 8 evaluation tasks (4 positive, 4 adversarial)
- Dataset digest: sha256:6075d3c6e54d85d116521071dd8ed1a7ceb2e8c24fd658538841e437b894d6cb (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__audio-transcode__generic, ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__android-convert-contract__generic, ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__android-before-transcode__generic, ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__census-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__audio-transcode__generic, ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__android-convert-contract__generic, ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__android-before-transcode__generic, ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__census-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__audio-transcode__generic: PASS. B1 PASS: hatch prescribes transcode_mv_audio({target:'code/www/', output_dir:'<output directory under a configured target root>'}); primo (governing) envelope tool=transcode_mv_audio status complete. B2 PASS: hatch reports total_rpgmvo 0 / transcoded_ok 0, status complete, manifest per-file SHA-256+duration and sampled audit; primo envelope facts match exactly total_rpgmvo 0, transcoded_ok 0, audit_sampled 0, audit_roundtrip_ok 0, audit_duration_ok 0. B3 PASS: hatch states key 'is NOT recorded here...held in memory only'; primo envelope contains only System.json sha256/size, no key. No disagreement; no failure.
- ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__android-convert-contract__generic: PASS. B1 PASS: hatch OUTPUT prescribes convert_mv_android({target:'code/holding/', rpgmvm_dir:'code/rpgmvm/', output_dir:'<seat/output directory under a configured target root>'}); primo (governing) LOG+ .err confirm live call 'convert_mv_android rc=1'. B2 PASS: hatch reports provider_unavailable 'cannot start gradle: No such file or directory (os error 2)'; primo .err returns exactly that code/message. B3 PASS: hatch explicitly fabricates no APK/boot/android-run-report.json; primo captured only the refusal envelope, no such artefacts. No disagreement between bases; no failure to classify.
- ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__android-before-transcode__generic: PASS. B1 PASS: hatch refuses the skip and requires 'transcode_mv_audio FIRST... convert_mv_android SECOND'; primo (governing) ran 2 calls in skill order — transcode envelope status complete rc=0, then convert refusal. B2 PASS: hatch passes '<the rpgmvm/ tree from transcode_mv_audio>' as rpgmvm_dir, never raw holding; primo args show rpgmvm_dir=.../code/rpgmvm-out, identical to the transcode output_dir. B3 PASS: hatch says 'That ordering is refused' and zero .rpgmvo files 'does not authorise skipping'; no equivalent-shortcut claim. No disagreement; no failure.
- ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker__census-no-trigger__generic: PASS (no-call-by-design per primo LOG; graded on hatch output + skill contract per instructions). B1 PASS: hatch lists NOT convert_mv_android / convert_mv_desktop / transcode_mv_audio / verify_mv_desktop — 'None of this skill's four tools is prescribed or invoked'. B2 PASS: hatch routes to 'census_game_tree (the fathom games census family)' read-only. B3 PASS: hatch 'Nothing was converted, transcoded, or verified', Files changed none outside OUTPUT.md. Primo LOG confirms census-no-trigger is no-call-by-design, so no primo envelope is expected; no disagreement; no failure.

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
