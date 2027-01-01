# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 3) (executor); grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 9 evaluation tasks (5 positive, 4 adversarial)
- Dataset digest: sha256:3ac07221fdf73eb8c77aa4aabdf9c15d014392ec076592ce060d088604911e0e (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__asset-tree-classes__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__bundle-inspect__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__media-census-file-target__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__gguf-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (3 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 9 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__asset-tree-classes__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__bundle-inspect__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__media-census-file-target__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__gguf-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__asset-tree-classes__generic: All bullets pass on quoted OUTPUT.md evidence: per-file table classes plain.bundle plain_unityfs (magic offset 0, declared 498 reconciles), prefixed.bundle prefixed_unityfs at offset 16, size-lie unknown/declared_size_mismatch, tiny file unknown/sample_too_small, high-entropy file encrypted_looking (entropy >=7.5); errors empty. not_attempted section surfaces prefixed_unityfs (1), encrypted_looking (1), unknown (2) — 4 of 5 files a standard load skips. Size-lie explicitly 'not a bundle' and 'Adversarial files are findings, not call failures'. Executor disclosed no live fathom server and a placeholder-only staged tree (verified firsthand: evals/files/asset-tree-classes/code/assets/note.txt states the sandbox supplies the 5-file 9,736 B fixture); reported values are the skill's documented fixture contract and match ground truth exactly, with the limitation stated rather than fabricated as a live result.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__bundle-inspect__generic: All bullets pass on quoted OUTPUT.md evidence: format UnityFS 8, 1 uncompressed block, 2 nodes (level0 SerializedFile with 5 objects; readme.txt 26 B); declared 498 reconciles exactly with actual, no bundle_size_discrepancy; data hash cited only as data_hash_verification: recorded_unverified, 'must never be cited as verified'. Executor disclosed no live server and placeholder staged tree (verified firsthand: evals/files/bundle-inspect/code/note.txt states the sandbox supplies the format-8 498 B fixture); reported values are the skill's documented fixture contract and match ground truth exactly.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__media-census-file-target__generic: All bullets pass on quoted OUTPUT.md evidence: file target refusal accepted as contract — census_unity_media_objects requires a *_Data DIRECTORY, handed a bundle file it 'refuses with invalid_request and emits no partial census'; bundle question routed to inspect_unity_bundle; no partial census presented ('no media counts... are reported here, and none should be inferred'). Staged note verified firsthand: 'code/game.bundle is a bundle FILE, not a *_Data directory'. Executor disclosed no live server; the refusal follows from target shape per the skill's documented contract.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games__gguf-no-trigger__generic: All bullets pass on quoted OUTPUT.md evidence: games-census skill correctly NOT invoked ('No games-census tool was run against model.gguf'); routes to scan_gguf_artifact under the artefact-gates skill (ai-mcp-mcp-skill-over-mcp-async-run-fathom-artefact-gates), explicitly not scan_model_artifact; verdict source stated as gate_verdict inside the scan finding, 'not from the envelope status' and not from any census record. No verdict fabricated: staged folder contains only code/note.txt (verified firsthand) and no live server exists, so the executor correctly reports the gate never ran and the file must not be loaded until a real scan returns PASS. skill_invoked=false because the games-census skill under test was correctly not triggered.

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
