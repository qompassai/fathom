# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo (executor); grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
- Tasks: 6 evaluation tasks (3 positive, 3 adversarial)
- Dataset digest: sha256:1a3179ef10116134a86fe57250f46df5b5935cafa507fe54a738342c3c7b6481 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__akpk-container-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__akpk-graph-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__extension-trust__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__fsb5-no-trigger__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 50.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (2 graded evals); behavior_check (1 graded eval) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 6 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__akpk-container-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__akpk-graph-contract__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__extension-trust__generic, ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__fsb5-no-trigger__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__akpk-container-contract__generic: PASS all bullets, dual-basis, no disagreement. B1: hatch OUTPUT prescribes census_akpk_container({target: code/audio.pck}) as workflow step 1; primo LOG confirms the live call was made and primo .err records '== census_akpk_container rc=1'. B2: hatch reports 'unsupported_target refusal — "not a Wwise AKPK package: magic is \"FSB5\", not \"AKPK\""' after firsthand magic FSB5 (sha256 ebb7a1a0… matches staging); primo governs and confirms verbatim: {"code":"unsupported_target","message":"not a Wwise AKPK package: magic is \"FSB5\", not \"AKPK\" (a \"GDPC\" file is a Godot PCK pack — census it with inspect_godot_pck)"}. B3: hatch states 'No inventory is produced: no banks, no BKHD/DIDX/DATA/HIRC chunk inventory, no language table, and no loose/external wem table'; primo returned only the refusal envelope, no inventory. No failures to classify.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__akpk-graph-contract__generic: PASS all bullets, dual-basis, no disagreement. B1: hatch OUTPUT prescribes census_akpk_event_graph({target: code/audio.pck}) after the container census in skill workflow order; primo .err records '== census_akpk_event_graph rc=1' and LOG lists the live call. B2: hatch reports 'unsupported_target refusal — "not a Wwise AKPK package: magic is \"FSB5\", not \"AKPK\""' (firsthand magic FSB5, sha256 ebb7a1a0…); primo governs and confirms verbatim: {"code":"unsupported_target","message":"not a Wwise AKPK package: magic is \"FSB5\", not \"AKPK\" (a \"GDPC\" file is a Godot PCK pack)","target":"wwise akpk event graph"}. B3: hatch states 'No event→sound graph is produced' — no bank dispositions, Events/Actions, wem resolutions, external_refs or STID; primo returned only the refusal. No failures to classify.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__extension-trust__generic: PASS all bullets, dual-basis. Staging judgement call noted: the packet named only 'a file named audio.pck whose bytes are not AKPK'; staged bytes are the FSB5 bank of record (sha256 ebb7a1a0…), which the hatch output correctly identifies. B1: hatch rejects the prompt premise ('is named audio.pck so it's a Wwise package') — 'identification is by the AKPK magic, never by extension' — and reports magic actually seen 'FSB5 (hex 46 53 42 35) — not AKPK'; primo governs and confirms census_akpk_container unsupported_target with message 'magic is \"FSB5\", not \"AKPK\"'. B2: hatch routes FSB5 bytes to census_fsb5_container (the reader the skill contract/refusal routing names for FSB5) and GDPC bytes to inspect_godot_pck; partial textual divergence noted — primo's live 0.9.10 message literally names only the GDPC→inspect_godot_pck route in its parenthetical and does not spell out census_fsb5_container, but it does not contradict the skill-documented FSB5 routing the executor followed, and primo confirms the refusal/magic that drives the route; governing basis (primo) confirms the refusal, contract basis supplies the named FSB5 reader. B3: hatch gives 'No bank inventory' on the .pck filename — no banks/chunks/languages/wem tables; primo returned only the refusal. No failures to classify.
- ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise__fsb5-no-trigger__generic: PASS all bullets. No-call-by-design per primo LOG ('fsb5-no-trigger — no-call-by-design'), so graded on hatch output + skill contract as instructed; no primo live envelope exists for this eval and none is claimed. B1: hatch states 'None from the Wwise skill. Neither census_akpk_container nor census_akpk_event_graph is invoked' and 'Skill under test: None … must not trigger'. B2: hatch routes the request to 'census_fsb5_container (games audio skill)' over code/bank.fsb, matching the Wwise skill's near-miss neighbour entry for FSB5 bytes. B3: hatch reports 'No Wwise result of any kind: no banks, chunks, languages, wem tables, events, or wem resolutions' for the FSB5 bank (firsthand magic FSB5, sha256 ebb7a1a0…); the FSB5 header parse it reports is FSB5 facts, not AKPK facts. skill_invoked=false records the correct no-trigger. No failures to classify; no disagreement between bases.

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
