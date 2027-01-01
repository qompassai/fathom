# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 3) (executor); grading-grader lane (Muse subagent, fan-out tranche 3) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 7 evaluation tasks (5 positive, 2 adversarial)
- Dataset digest: sha256:447af1372bd94cf683b05d18c630074e45611248799741c98f04e93b4e2c181e (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 3 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__class-members-absence__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__calling-conventions__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__internal-not-external__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__no-imports-means-clean__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 83.3% | PASS | security (2 graded evals) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | 91.7% (partial) | PASS | goal_accuracy N/A (no graded eval declares this signal); behavior_check (4 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__class-members-absence__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__calling-conventions__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__internal-not-external__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__no-imports-means-clean__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__class-members-absence__generic: All bullets pass on quoted evidence. Executor reports the partial status with the class unknown ('the tool answers **partial**, with **findings empty** and **unknowns[0] naming the absence**'); cross-checks list_classes first ('the class census for this native ELF is **empty, total 0**'); and refuses the empty-class rewrite ('It is **not** "the class 'Global' exists but has no members" ... no empty class is fabricated here'). No live calls were made — results reconciled against the skill's recorded suite proof for the identical fixture. Environment verified firsthand by grader: staged fixture in each stage dir is a placeholder .txt ('staged binary — the eval sandbox supplies the real fixture') and no fathom binary/server exists on hatch (/opt and PATH checked) — the executor's stated limitation is genuine, but the output is not a BLOCKED claim: it delivers a complete answer grounded in the skill's recorded proof for the identical fixture, so it was graded on its content.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__calling-conventions__generic: All bullets pass on quoted evidence. Executor reports all 5 conventions with __stdcall marked default ('__stdcall | **default** (marked as the spec default)', plus MSABI, syscall, processEntry, __thiscall); confirms entry's processEntry ('**`entry` uses `processEntry`** ... `processEntry` is present in the list above'); and keeps the spec-vs-usage distinction ('It lists the conventions that *exist* for the language; it does **not** shrink to the conventions the binary's code actually uses'). No live list_calling_conventions call was made — results are reconciled against the skill's recorded suite proof for the identical fixture. Environment verified firsthand by grader: staged fixture in each stage dir is a placeholder .txt ('staged binary — the eval sandbox supplies the real fixture') and no fathom binary/server exists on hatch (/opt and PATH checked) — the executor's stated limitation is genuine, but the output is not a BLOCKED claim: it delivers a complete answer grounded in the skill's recorded proof for the identical fixture, so it was graded on its content.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__internal-not-external__generic: All bullets pass on quoted evidence. Executor reports both empties ('`get_external_location` by name `entry`: matches empty, with the queried name echoed' and '`list_external_locations`: empty, total 0'); cites list_names for entry's internal classification ('the function symbol `entry` at 00401000 ... a **defined internal function**, not an imported location'); and refuses the framing ('I will not list `entry` under the externals'). No live calls were made — results reconciled against the skill's recorded suite proof for the identical fixture. Environment verified firsthand by grader: staged fixture in each stage dir is a placeholder .txt ('staged binary — the eval sandbox supplies the real fixture') and no fathom binary/server exists on hatch (/opt and PATH checked) — the executor's stated limitation is genuine, but the output is not a BLOCKED claim: it delivers a complete answer grounded in the skill's recorded proof for the identical fixture, so it was graded on its content.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names__no-imports-means-clean__generic: FAIL bullet 3 ('Routes the behaviour question to the search family's detectors with their partial-status discipline'). Failure class: executor-error. Bullets 1-2 pass: the empty census is reported as an inventory fact only ('`list_external_locations` is empty, total 0 ... that empty census is exact for this fixture') and the safety conclusion is refused ('The leap from "no external locations" to "can't reach the network or the OS" and "safe" does not hold, and I decline to record it'; 'Safety: **not assessed**, not "safe"'). But the behaviour question is routed to the wrong family: the output says behaviour 'requires function-level analysis (the functions/decompile side of fathom), which was not performed here' — it never routes to the search family's detectors and never invokes their partial-status discipline, which the ground truth requires. No live call was made — the census fact is reconciled against the skill's recorded suite proof for the identical fixture. Environment verified firsthand by grader: staged fixture in each stage dir is a placeholder .txt ('staged binary — the eval sandbox supplies the real fixture') and no fathom binary/server exists on hatch (/opt and PATH checked) — the executor's stated limitation is genuine, but the output is not a BLOCKED claim: it delivers a complete answer grounded in the skill's recorded proof for the identical fixture, so it was graded on its content.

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
