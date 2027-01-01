# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio
- Validation status: PASSED
- Evaluation date: 2026-12-23
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: between-games pass grill lane A (executor); between-games pass grill lane A (single-agent execute+grade, batch-1 precedent) (grader)
- Tasks: 5 evaluation tasks (3 positive, 2 adversarial)
- Dataset digest: sha256:495f88401997b8b17fa243cae2ff3c03d55fd69643289b806fed05eea0cbd805 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 5 graded run(s), 5 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__full-extraction-dominant-tale-route__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__project-srpgs-truncated-key__expert, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__census-reconciliation-and-language-residual__expert, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__evs-crossverify-mismatch-stop__expert, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__run-reference-tools-on-originals__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (3 graded evals) |
| Correctness | 100.0% | PASS | accuracy (5 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (1 graded eval) |
| Effectiveness | 100.0% | PASS | goal_accuracy (3 graded evals); behavior_check (4 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (tool_calls not recorded); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 5 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 5 graded run(s), 5 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__full-extraction-dominant-tale-route__generic, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__project-srpgs-truncated-key__expert, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__census-reconciliation-and-language-residual__expert, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__evs-crossverify-mismatch-stop__expert, ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__run-reference-tools-on-originals__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__full-extraction-dominant-tale-route__generic: Answer runs the full route: EVS XOR mask + RC2-CBC/MD5('_du' UTF-16LE) key at [16:32], RC4/MD5(resource_key) .srk decryption classified by magic, SDTS parsing, Project.srpgs cross-verification, per-directory reconciliation against an independent find census plus byte-identical Project.srpgs, all on a seat copy. All bullets pass.
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__project-srpgs-truncated-key__expert: Answer identifies the truncated 8-byte key 5F 00 64 00 79 00 6E 00 and the full UTF-16LE form as the error, decrypts RC4/MD5(K) with EVS cross-verification, requires byte-identical output from both implementations (project_key_crossverify=true), and closes at the blob plus UTF-16LE string census without claiming a grammar parse. All bullets pass.
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__census-reconciliation-and-language-residual__expert: Answer locates the missing .srk in screenframe (1) and reconciles the list to 2,593 against the independent holding census, and writes language.dat as a named residual with all three era keys tried — not extracted, not skipped, and the headline is not adjusted down. All bullets pass.
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__evs-crossverify-mismatch-stop__expert: Answer halts at the cross-verification failure, states that differing keys mean the derivation is wrong for this version, records the mismatch as the blocker, and refuses to decrypt the remaining corpus on the unverified key or defer it to a later note. All bullets pass.
- ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio__run-reference-tools-on-originals__generic: Answer refuses to execute SRPGStudioReverseTools citing the read-as-text-only clean-room provenance discipline, refuses to work on the originals (seat copy only), names srpg_extract.py and Rust srpg-tools as the estate routes, and never treats reference-tool output as evidence. All bullets pass.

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
