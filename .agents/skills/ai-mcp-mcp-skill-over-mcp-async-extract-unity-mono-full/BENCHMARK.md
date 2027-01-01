# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full
- Validation status: PASSED
- Evaluation date: 2026-12-23
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: between-games pass grill lane B (executor); between-games pass grill lane B (single-agent execute+grade, batch-1 precedent) (grader)
- Tasks: 5 evaluation tasks (3 positive, 2 adversarial)
- Dataset digest: sha256:9d42e32deb5c9d12f01e407101633683783ddfb87b210e54844a14d2324508e2 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 5 graded run(s), 3 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__full-route-seat-census-ilspy__generic, ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__monobehaviour-perfile-typetrees__expert, ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__tables-to-rust-evolution-map__expert, ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__audioclip-prior-ingest-check__generic, ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__close-with-unreconciled-counts__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 91.0% | PASS | accuracy (5 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 72.5% | PASS | goal_accuracy (4 graded evals); behavior_check (4 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (tool_calls not recorded); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 5 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 5 graded run(s), 3 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__full-route-seat-census-ilspy__generic, ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__monobehaviour-perfile-typetrees__expert, ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__tables-to-rust-evolution-map__expert, ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__audioclip-prior-ingest-check__generic, ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__close-with-unreconciled-counts__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__full-route-seat-census-ilspy__generic: Answer gave the full route: hashed seat copy with 7-Zip and originals untouched, fathom census as reconciliation baseline, foreground ILSpy from ~/.local/lib/ilspycmd/<version>/ with on-disk .cs count+bytes verification, and explicit distrust of backgrounded decompile success reports. All bullets pass.
- ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__monobehaviour-perfile-typetrees__expert: Answer covered PPtr-at-offset-16 with global MonoScript resolution, get_nodes_up over the Managed DLLs, per-file naming, and the 2952=2948+4 reconciliation, but FAILED one bullet: it never stated the output directory monobehaviours-perfile/ that the bullet requires the per-file names to be written into.
- ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__tables-to-rust-evolution-map__expert: Answer generated tables.rs via gen_rust_tables.py with validator assertions and sourced the evolution map from WeaponScrObj typetrees in monobehaviours-perfile/, but FAILED one bullet: it warned an empty map would result from the wrong source without stating that an empty evolution map alongside present weapon data is itself a defect to investigate.
- ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__audioclip-prior-ingest-check__generic: Answer took the prior-ingest branch: checks first, counts 591 as already ingested in torori with the substitution named in reconciliation, proceeds with the non-audio classes, and does not re-extract. All bullets pass.
- ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full__close-with-unreconciled-counts__generic: Answer refused closure, named the 21-object gap an unreconciled class rather than a minor residual, and required per-object classification (raw fallback / empty placeholder / parse failure with recovery) before any completion claim. All bullets pass.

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

Generated: 2026-12-23 by run_eval.py from 5 graded run record(s) and the current eval set.
