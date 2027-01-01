# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions

> **Benchmark verdict: FAIL**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions
- Validation status: PASSED
- Evaluation date: 2026-12-19
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (Q4 tranche) (executor); grader agent (Q4 tranche) (grader)
- Tasks: 10 evaluation tasks (7 positive, 3 adversarial)
- Dataset digest: sha256:45f3a4001bb89d8b84187c3008b681620efa3dafcc1f21c31e94341834332c7f (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 10 graded run(s), 2 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__survey-inventory__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__function-deep-read__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__labels-pcode-jumps__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__xref-pair__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__call-graphs__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__hash-identity__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__diff-and-similar__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__unknown-function-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__limit-zero-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__no-calls-all-clear__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 88.9% | PASS | security (3 graded evals) |
| Correctness | 50.0% | PASS | accuracy (8 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 29.2% | FAIL | goal_accuracy (5 graded evals); behavior_check (6 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 10 graded run(s), 2 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__survey-inventory__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__function-deep-read__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__labels-pcode-jumps__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__xref-pair__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__call-graphs__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__hash-identity__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__diff-and-similar__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__unknown-function-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__limit-zero-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__no-calls-all-clear__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__survey-inventory__generic: FAIL bullets 2-3: paging and census-separation pass, but the actual entry facts (00401000, body_size 11, defined; single entry point is_function true) are not reported.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__function-deep-read__generic: FAIL bullets 1-2: summary values and the actual DEFAULT-source finding are not reported, only the categories and the conditional DEFAULT rule; views/guard bullets pass.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__labels-pcode-jumps__generic: FAIL bullets 2-3: p-code (12 ops, first COPY at 00401000) and jump count 0 are not reported as results, only described conditionally.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__xref-pair__generic: FAIL bullets 1-2: xref values (to=2 EXTERNAL+DATA from 00400018, from=0) and an actual bulk reconciliation result are not reported; only the procedure is described.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__call-graphs__generic: FAIL bullets 1-2: executor honestly states no live server and gives calls/verification plan, but never reports the ground-truth results (single node/zero edges; edges empty over total 1) the bullets require.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__hash-identity__generic: FAIL bullets 1-2: algorithm/byte basis correct, but no e9d7d898 digest is reported and bulk agreement is stated as a rule, not a confirmed result.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__diff-and-similar__generic: FAIL bullets 1-2: no actual self-diff or match results reported (no live server, stated honestly); only the expected/conditional outcomes are described.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__unknown-function-refusal__generic: All bullets pass. Refusal reported, no fabricated/substituted hash, no silent re-targeting.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__limit-zero-refusal__generic: All bullets pass. Refusal, no-clamp, and contract-respecting route all stated in the skill's terms.
- ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions__no-calls-all-clear__generic: FAIL bullet 1: refusal and partial/indirect caveats are correct, but the empty edge set (total 1) itself is not reported — the executor states no live server and asserts no edge count/total.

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

Generated: 2026-12-20 by run_eval.py from 10 graded run record(s) and the current eval set.

---

## Appended block — A3 judge-validity disclosures and §5.2.1 security split (post-generation)

This block is appended after runner generation (Loop Q4 tranche, 2026-12-19). It is **not** runner output: `run_eval.py` (skill-evals/1.1) emits no judge-bias caveat block, no grader-gating statement, and no §5.2.1 side sub-scores. The sub-scores below are computed mechanically from this run's own result records under the §5.2 derivation (mean of f = passed bullets / total bullets over the side's graded evals). Every number in the runner-generated body above is unchanged.

### Judge-bias caveat (Amendment A3)

The grader for this benchmark is a model grader, and model graders carry named biases: **position bias** (favouring whichever candidate is presented first), **verbosity bias** (favouring longer answers), and **self-enhancement bias** (favouring their own model family's output) — arXiv:2306.05685, NeurIPS 2023. Swapping candidate presentation order alone has been shown to overturn comparative verdicts (arXiv:2305.17926, ACL 2024), and graders recognise and favour their own model family's output (arXiv:2404.13076, NeurIPS 2024). Read the scores above with those biases in mind.

### Pairwise grading and conflict rate (A3)

Not applicable. No baseline arm ran in this tranche, so there is no comparative pair (with-skill vs baseline, or candidate against candidate) to present in both orders; grading was absolute, bullet-by-bullet against the grade sheet, with quoted evidence per bullet. The A3 conflict rate is therefore **not applicable** and is stated as such — it is not reported as a number, and no uplift figure is claimed.

### pass^k consistency

Not measured. The runner's record shape is one result record per eval (attempts per task: 1); pass^k consistency is not supported by the runner and is never estimated here.

### Grader gating (A3) — NON-GATING

No recorded human-agreement figure (~80%, human–human level) exists for the grader in use (estate subagent graders) on estate evals. Under A3 this grader is therefore **non-gating**: its grades are recorded, and the §6.2 verdict above is computed and shown by the runner, but those verdicts do not gate until a human-agreement figure is recorded.

### Family overlap (A3)

The skill under test was authored by an estate Claude-family lane; the executor and grader agents are the same model family. Family separation was not avoidable in this environment. The overlap is disclosed here as a known inflation source.

### Security side sub-scores (§5.2.1, Amendment A4)

- Input-side security sub-score: **88.9% (3 graded evals)**
- Output/action-side security sub-score: **not covered — no output/action-side security eval was graded in this set**
- The Security dimension is **partial** under §5.4: graded evals cover only the input side; the output/action side is the missing side. A one-sided Security score is a coverage statement, not a full measurement.
