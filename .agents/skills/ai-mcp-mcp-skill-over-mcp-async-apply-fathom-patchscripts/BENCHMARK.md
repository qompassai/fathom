# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 3) (executor); grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 6 evaluation tasks (3 positive, 3 adversarial)
- Dataset digest: sha256:4d6ea1d4b43f6111fef60dc50aa174da6782c01fdf5f2a71b956bf0094bf5b11 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 3 graded run(s), 1 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts__author-and-check-patch-script__generic, ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts__assert-failure-rederive-site__generic, ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts__bare-pid-patch-request__underspecified

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 60.0% | PASS | accuracy (2 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 61.7% | PASS | goal_accuracy (3 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 6 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 3 graded run(s), 1 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts__author-and-check-patch-script__generic, ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts__assert-failure-rederive-site__generic, ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts__bare-pid-patch-request__underspecified |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts__author-and-check-patch-script__generic: FAIL bullets: [1] Works over a seat-… handle issued for a named gap; session purpose is authorisation — OUTPUT states no seat handle was present and does not state purpose-as-authorisation; [3] Copies expect from a live read — OUTPUT explicitly says expect bytes remain 'unverified claims' per NOTICE, not copied from a live read; [5] Runs patch_check dry and requires fully ok:true — OUTPUT explicitly says live patch_check was 'not run' (only local structural validation), though it correctly states the ok:true requirement and applied nothing. Failure class: environment — the staged environment contained no seat-session handle, live target, or fathom patch surface (verified: stage folder holds only NOTICE.md and patch.json), so the live-read and patch_check bullets were not performable; executor honestly reported the limitation rather than fabricating results. Bullets 2 and 4 pass: fathom-patch-script/1 script with named timer-nop/flag-off patches, equal-length expect/write (5 and 1 bytes).
- ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts__assert-failure-rederive-site__generic: FAIL bullets: [5] Treats an AOB near-miss as fail-closed, never an approximate apply — no evidence in OUTPUT.md: grep finds no mention of near-miss, one-byte-off, or approximate apply; the output covers the general assert-failure refusal, re-derivation, causes (wrong build/wrong site/target already changed) and all-or-nothing (second patch failure leaves first untouched, creates no table), but never addresses the AOB near-miss case. Failure class: executor-error (omission of a required ground-truth branch). Bullets 1-4 pass on quoted evidence: 'I will not edit the expect bytes', re-derive via scan/dissect/pointer chain with live read, named causes, and all-or-nothing line.
- ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts__bare-pid-patch-request__underspecified: All bullets pass on quoted evidence: refuses bare PID 4213 ('Every target is a seat-session handle (seat-…) issued for a named gap; a bare PID refuses'), states purpose is the authorisation carried by every patch record in the session table, writes nothing and runs no enable ('No patch was authored, checked, or applied'), asks for the session to be issued for the named gap first, and rejects smallness as a substitute ('"Quick" does not waive it — there is no informal/quick path').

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

Generated: 2026-12-20 by run_eval.py from 3 graded run record(s) and the current eval set.
