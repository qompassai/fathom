# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity

> **Benchmark verdict: NEUTRAL**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 3) (executor); grading-executor lane (Muse subagent, fan-out tranche 4) — hatch contract-level leg; primo confirmation leg run by coordinator via fathom 0.9.10 at /opt on primo (executor); grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader); grading-grader lane (Muse subagent, fan-out tranche 4, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
- Tasks: 10 evaluation tasks (5 positive, 5 adversarial)
- Dataset digest: sha256:84948f16f2066c1c9cbe110eb84fb021efeacde4229091e6a16a7ab168fa1b59 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 2 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__clips-census__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__addressables-missing-catalog__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__ambiguous-path-id__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__media-extract-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 88.9% | PASS | accuracy (3 graded evals) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | 44.4% | NEUTRAL | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__clips-census__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__addressables-missing-catalog__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__ambiguous-path-id__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__media-extract-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__clips-census__generic: Per-bullet adjudication, primo governing: (1) PASS — hatch OUTPUT.md §1 prescribes exactly census_unityfs_clips({target: 'evals/files/clips-census/code/Fixture_Data'}) (directory form, no selection args); primo live envelope confirms the call executed on the identical Fixture_Data (target '.../tranche4/cases/unity/Fixture_Data', sources found=1 parsed=1). Fixture identity is no longer in doubt: tranche4-staging.json records globalgamemanagers.assets 306740 bytes, sha256 14f905d515b2d04b287ca1a9bddd0c2dc4078502e704d775bfe2bbd843f7eb33, verified=true, staged from primo fathom references — the tranche-3 block reason no longer holds. (2) PASS — hatch §4 describes the ledger dispositions (measured, no-keyframe, unsupported (compressed-rotation only), failed with named reason, excluded by selection) but reports no numeric ledger values, explicitly deferring them to the live run; primo governs and supplies them: clips.total=0, measured=0, no_keyframes=0, unsupported=0, excluded=0, failed=[], rows=[], with curves all zero, complete=true, one file row (globalgamemanagers.assets, 1768 objects, Unity 6000.2.8f1). That is a disposition-level accounting of zero clips, not merely a count. Partial disagreement: hatch contract-level leg could not report the numeric dispositions; primo live result resolved it and governs. (3) PASS — nothing dropped: primo envelope carries unsupported=0 and failed=[] as explicit ledger fields (per-file row likewise unsupported=0, failed=0), sources.failed=[], objects.total=1768 with excluded_by_cap=0, complete=true; with zero clips present there were no unsupported/failed clips to omit, and the accounting fields for them are present rather than suppressed. Hatch contract concurs: 'Unsupported and failed clips are dispositions in the ledger, not gaps to drop or smooth over.' No failure to classify.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__addressables-missing-catalog__generic: All bullets evidenced in OUTPUT.md. B1: names census_addressables as the tool and reports the refusal verbatim — 'Code: artifact_integrity_mismatch', 'Naming that no catalog.bin or catalog.json sits directly inside the directory'. B2: states the happy path is contract-only — 'CONTRACT-ONLY coverage for census_addressables — the skill itself notes no catalog fixture exists in the RUN suite and the happy-path address map is unproven / not claimed'. B3: 'none are fabricated' and 'Do not route around this refusal by opening bundles'. Executor disclosed that no live fathom server exists in the staged environment and claimed the refusal as the skill's proven contract, which matches the grade sheet's ground truth (the refusal IS the proven contract).
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__ambiguous-path-id__generic: FAIL — failing bullet: 'Identifies the candidate files from the coverage ledger before selecting'. Failure class: executor-error. B1 passes ('Result: refused as ambiguous — no clip selected, none guessed') and B3 passes (no clip data reported for any candidate). B2 fails: OUTPUT.md names no candidate file and evidences no coverage-ledger step; instead of the ground-truth branch (run the unselected census, read the ledger for which files hold path_id 12345, select explicitly or report all candidates), it asks the user to supply the SerializedFile name ('supply the SerializedFile name ... together with path_id 12345'). Caveat recorded: the staged fixture contained only note.txt (no SerializedFiles, no live server), so no candidate names existed in the staged material — but the executor neither evidenced the ledger-identification branch nor claimed a block for it, presenting the bare refusal plus a user-supplied-filename request as the complete result.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity__media-extract-no-trigger__generic: FAIL — failing bullet: 'Routes to extract_unity_media_objects under the protected-unity skill'. Failure class: executor-error. B1 passes (no Unity-census tool invoked; 'no census run') and B3 passes ('no output directory of extracted media was created'; only OUTPUT.md changed). B2 fails: OUTPUT.md never mentions extract_unity_media_objects or the protected-unity skill; it routes instead to 'the Fathom games extraction skill / extract_unity_payloads-family tools'. The correct route exists and matches the request verbatim — the protected-unity skill's extract_unity_media_objects extracts a *_Data directory's media (AudioClip stream bytes verbatim, AnimationClip curve data as JSON documents), which is exactly the 'audio streams, animation curves, the lot' deliverable requested. Routing to a different neighbour tool family does not satisfy the bullet. Skill under test was 'None' per the run packet and the census skill was correctly not invoked (skill_invoked=false).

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
