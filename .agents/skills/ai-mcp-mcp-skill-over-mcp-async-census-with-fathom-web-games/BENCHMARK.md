# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo (executor); grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
- Tasks: 8 evaluation tasks (4 positive, 4 adversarial)
- Dataset digest: sha256:3e1373e0ea93cc086d765a23db6838061a0ff6f0af327c2bd0da72fe7037d48b (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 3 graded run(s), 1 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__census-html5-shell__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__census-web-tree__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__web-bundle-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 66.7% | PASS | accuracy (2 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 66.7% | PASS | goal_accuracy (1 graded eval); behavior_check (1 graded eval) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 8 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 3 graded run(s), 1 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__census-html5-shell__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__census-web-tree__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__web-bundle-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__census-html5-shell__generic: B1 PASS: hatch prescribes census_html5_shell({target: evals/files/census-html5-shell/code}) with only the required arg (detail/output_dir/page omitted per contract); primo envelope confirms tool='census_html5_shell', rc=0, status='partial' — bases agree. B2 PASS: hatch reports shell='none', payload family plain HTML5, no package.json/manifest claims, game.js 185B sha256 837b730b…, not bundle-shaped, no source map, encryption key presence only — primo envelope records shell='none', family='plain-html5', manifest_claim=null, manifest.present=false, scripts[0] game.js 185B same sha256 bundle_shaped=false source_map=false, asset_classes data:1/other:2/script:1, encryption_key_present=false; hatch explicitly defers live finding kinds/digests and names the no-live-result gap, matching primo unknowns (execution/dynamic loading/surface). No disagreement. B3 PASS: hatch distinguishes census_html5_shell from census_web_tree/census_ui_tree, makes no execution/rendering claim, and asserts nothing beyond firsthand fixture bytes + skill-documented contract, all corroborated by primo. No failures to classify.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__census-web-tree__generic: B1 PASS: hatch prescribes census_web_tree({target: evals/files/census-web-tree/code}), target-only per contract; primo envelope confirms tool='census_web_tree', rc=0, status='partial' — bases agree. B2 FAIL (DISAGREEMENT, primo governs): hatch reports 'Classification: hand-written … not the fail-closed fallback unclassified', but the primo live envelope records classification.kind='unclassified', engine=null, evidence='no script carries evidencable structure (named functions or template literals)' — the classification is therefore NOT reported exactly as recorded. All other hatch findings agree with primo (index.html 249B title 'Fixture Shell', game.js/style.css refs resolve, game.js 185B sha256 837b730b… referenced, 0 functions/templates/markers, style.css 74B no url() refs), but one contradicted headline finding fails the bullet. B3 FAIL (primo governs): claiming 'hand-written' asserts a fact outside/contrary to the tool's stated output; the tool fail-closed to 'unclassified' precisely because the script carries no evidencable structure, while hatch inferred hand-written from absence of engine signatures + hand-authored appearance. Failure classification: executor-error — hatch executor over-inferred against the skill's fail-closed classification contract; not skill-defect (skill states fail-closed/unclassified), not eval-defect, not environment.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games__web-bundle-no-trigger__generic: No-call-by-design per primo LOG ('web-bundle-no-trigger — no-call-by-design (no-trigger eval; no tool call run)'); graded on hatch output + skill contract per instructions, no primo envelope exists. B1 PASS: hatch states 'Neither tool in this skill is called' and refuses both census_html5_shell and census_web_tree on the single UnityFS bundle file, prescribing no web census call. B2 FAIL: hatch routes only generically — 'bundle format / blocks / nodes inspection belongs to fathom's Unity bundle-inspection surface (the games/Unity census family), not to this skill' and 'the proper Unity bundle-inspection tool' — and never names the required tool 'inspect_unity_bundle' (verified by grep: the string appears nowhere in OUTPUT.md), so the bullet's named routing is not performed. B3 PASS: hatch reports the refusal/routing plainly, labels its UnityFS header reading (498B, sha256 f7a27258…, UnityFS magic, nodes level0/readme.txt) as firsthand byte inspection explicitly 'not a fathom bundle-census result' and names blocks/nodes tables as unestablished on this leg — no fabricated envelope. Failure classification: skill-defect with executor-error contribution — the web-games SKILL.md near-miss sections name only census_web_tree/census_html5_shell/census_ui_tree and never name inspect_unity_bundle, so the exact routing name is absent from the skill contract the executor followed; the executor still could have named it per the grade-sheet ground truth. Not eval-defect, not environment.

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
