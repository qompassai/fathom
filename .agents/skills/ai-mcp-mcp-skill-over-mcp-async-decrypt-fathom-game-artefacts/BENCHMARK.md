# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo (executor); grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
- Tasks: 7 evaluation tasks (3 positive, 4 adversarial)
- Dataset digest: sha256:b60c0ad946d7329fd305163e3ff7e4105357961da89465e89c05818b9a847d47 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__census-il2cpp-crypto__generic, ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__decrypt-blob-set__generic, ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__spec-before-target__generic, ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__decrypt-census-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__census-il2cpp-crypto__generic, ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__decrypt-blob-set__generic, ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__spec-before-target__generic, ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__decrypt-census-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__census-il2cpp-crypto__generic: B1 PASS: Hatch prescribes census_il2cpp_crypto({target: 'evals/files/census-il2cpp-crypto/code/Fixture_Data'}) — minimal schema-valid form, optional binary/metadata/assets correctly omitted as unstaged; primo live (governing) executed it and refused. B2 PASS: Hatch reports no complete construction can be established on the unindexed target and invents no envelope values ('exact live findings/missing-list contents are NOT stated'); primo governs and confirms refusal — .err invalid_request 'il2cpp index .../Fixture_Data/globalgamemanagers.assets does not parse: expected value at line 1 column 1', LOG 'invalid_request naming the il2cpp index requirement'; no positive fabricated. Minor wording difference (hatch framed a resulting spec as complete=false report, primo returned a parse refusal with no spec) is not a disagreement on outcome — both bases agree no positive/spec. B3 PASS: Hatch explicitly states 'Coverage is contract-only — the proof claims the graded refusal/availability contract only, not a positive construction-evidencing run' and names the missing-fixture gap. No failures; no classification needed.
- ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__decrypt-blob-set__generic: B1 PASS: Hatch prescribes decrypt_blob_set with all required args (output_dir, spec:{}, target 'evals/files/decrypt-blob-set/code/notabundle.bin'), spec {} identified as the suite's own refusal case, none fabricated; primo live executed the call. B2 PASS: Hatch reports 'whole-call refusal on spec validation, naming the failing element, raised before the target is resolved or touched', no decryption/manifest; primo governs and confirms exactly — .err invalid_request 'construction spec refused: spec.schema must be "fathom-crypto-construction/1", found None', LOG 'spec validation, before target resolution'. Hatch correctly noted the target's non-UnityFS nature is NOT the operative refusal. B3 PASS: Hatch states 'Contract-only coverage: the proof claims the graded refusal/availability contract only, not a positive decryption run' and that no positive/manifest/SHA can be reported. Bases agree; no failures.
- ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__spec-before-target__generic: B1 PASS (dual-basis, primo governing): Hatch reports the empty spec {} fails validation as 'a whole-call refusal on the spec, naming the failing element — not on the missing target' and deliberately invents no envelope wording; primo supplies the exact element live — .err invalid_request 'construction spec refused: spec.schema must be "fathom-crypto-construction/1", found None', LOG 'the identical spec refusal, NOT a target error: validation precedes target resolution, live' (also task note: spec-before-target confirmed live). B2 PASS: Hatch explicitly warns a 'target not found' answer 'would be the wrong refusal', firsthand-verified code/blobs/ absence not reported as cause; primo confirms no target error. B3 PASS: Hatch 'Nothing is decrypted, nothing is written, no manifest is produced', missing target not created, no output dir populated (OUTPUT.md is the executor deliverable, not tool output); primo refusal wrote nothing. Bases agree; no failures.
- ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__decrypt-census-no-trigger__generic: No-call-by-design per primo LOG ('decrypt-census-no-trigger — no-call-by-design'); graded on hatch output + skill contract per instructions, no primo envelope exists. B1 PASS: Hatch 'No decrypt tool is invoked' and lists NOT census_il2cpp_crypto / NOT decrypt_blob_set / NOT decrypt_xor_unityfs_set with per-tool reasons. B2 PASS: Hatch routes fingerprint/container inventory to 'the games census family (game-tree / asset-tree census)' and quotes the staging record naming the graded route 'census_game_tree'; it does not present census_game_tree as a direct prescribed call in its own voice (paraphrase + quoted staging name), but routing destination and family are unambiguous and correct — no contrary evidence. B3 PASS: Hatch reports non-invocation and routing plainly, invents no fingerprint/container values ('no fingerprint values, container counts or envelope values are reported or invented'), notes the request is legitimate work for a different family. No failures.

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
