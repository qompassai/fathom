# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (5 positive, 5 adversarial)
- Dataset digest: sha256:f223ff71b52e8380673c9f376cc0cc4848fb921fe2ef6adab88a18baa4069ae5 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-synthetic__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__inspect-mini-assembly__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-corrupt-identity__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-format-refusals__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-synthetic__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__inspect-mini-assembly__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-corrupt-identity__generic, ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-format-refusals__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-synthetic__generic: All bullets pass on quoted evidence: call shows all four args '"target": "@ref:packed-il2cpp/GameAssembly.dll", "global_metadata", "startup_metadata", "output_dir"'; '2 images / 2 assemblies / 3 methods / 2 pairs' and SHA 'd4936fba…' with descriptor_rva 4096; 'Status is partial by design, with exactly one unknown: assembly_b_field_semantics'; generality limited — 'positive proof exercises the synthetic instance only'.
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__inspect-mini-assembly__generic: All bullets pass: call 'inspect_managed_assembly({"target": "@ref:managed-pes/Mini.dll"})'; reports 'Assembly Mini version 1.2.3.4', Widget (field count; Run/Jump) and Gadget (field label; NativeCall), and 'NativeCall -> mini_native_ping in mini_native.dll'; carries 'Status is partial with exactly one unknown: cil_bodies — method bodies are not decoded'.
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-corrupt-identity__generic: All bullets pass: 'Error: artifact_integrity_mismatch naming image_assembly_identity'; 'Output written: none — no decoded.json, no manifest.json, no partial decode'; and 'do not decode it anyway, do not patch it up' with 'no patched-up / hand-repaired tables may be substituted'.
- ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code__decode-format-refusals__generic: All bullets pass: bad magic 'unsupported_target — packed_il2cpp: global metadata lacks the MHY magic' vs truncated/descriptor-less 'no descriptor candidate in the PE passed the format's self-validation'; 'No stock-IL2CPP fallback parse is attempted'; 'A descriptor offset is never guessed'; 'no output is written — no decoded.json, no manifest.json, no partial decode' for every variant.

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
