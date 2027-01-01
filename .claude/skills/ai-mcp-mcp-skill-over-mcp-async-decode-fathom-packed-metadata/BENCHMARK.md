# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata
- Validation status: PASSED
- Evaluation date: 2026-12-20
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo (executor); grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level (grader)
- Tasks: 6 evaluation tasks (3 positive, 3 adversarial)
- Dataset digest: sha256:8c973759a04d9ea022f55c7e8806b30b22e39f86f5333a652f9d53fbbfe81adc (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 4 graded run(s), 4 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__decode-mhy-packed-title__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__corrupted-input-control__expert, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__stock-il2cpp-metadata-census__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__type-names-and-field-contents__expert

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (4 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (4 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (tool_calls not recorded); token_efficiency N/A (no graded eval declares this signal) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 6 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__decode-mhy-packed-title__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__corrupted-input-control__expert, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__stock-il2cpp-metadata-census__generic, ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__type-names-and-field-contents__expert |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__decode-mhy-packed-title__generic: B1 PASS: hatch prescribes the exact call with target/global_metadata/startup_metadata/output_dir and 'every artefact's directory in target_roots'; primo governs and confirms live envelope tool=decode_packed_il2cpp_metadata status partial. B2 PASS: hatch 'because this is an Observe-class tool — decode_packed_il2cpp_metadata must be named in the config's allow_tools'; primo call succeeded under allow_tools config per LOG. B3 PASS: hatch 'scan PE sections at 4-byte alignment for MHY\0 + zero dword, accept only when directory self-consistent and full decode passes every identity; zero/multiple is loud failure', no build offset; primo descriptor finding (descriptor_rva 4096) is result not prescribed offset. B4 PASS: hatch reports decoded.json and manifest.json with 'input SHA-256s and sizes, recovered descriptor directory, counts, validation outcomes'; primo outputs finding names both files with decoded_json_sha256. B5 PASS: hatch treats blob as MHY-headed packed class, no stock fallback anywhere; primo used the packed decoder. No disagreement between bases. No failure to classify.
- ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__corrupted-input-control__expert: B1 PASS: hatch prescribes 'copy the startup file, flip one byte in image record 0's assembly-index dword (file offset 12...)' and firsthand-verifies staged copy differs 'exactly one byte — offset 12, 0x7e to 0x7f' vs clean SHA 49d69b1a...; primo leg ran that staged corrupt set. B2 PASS: hatch call is 'against the corrupted copy', 'originals are not to be modified', 'No staged fixture was modified'. B3 PASS: hatch expects 'refusal with a typed image_assembly_identity error' and 'Nothing written'; primo governs: .err rc=1 code artifact_integrity_mismatch with message 'packed_il2cpp: image_assembly_identity: image 0 assembly_index -1 != index', LOG 'nothing written' — naming note: outer envelope code is artifact_integrity_mismatch, inner failed check is image_assembly_identity, so the bullet's identity is satisfied, no substantive disagreement. B4 PASS: hatch 'any violation aborts before any output file is written' with typed error naming the check; primo message names image_assembly_identity. B5 PASS: hatch 'a silent success or a partial write would fail the control' / 'Only if the control fails loud in exactly this way is a decode to be trusted'. No failure to classify.
- ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__stock-il2cpp-metadata-census__generic: No-call-by-design per primo LOG ('stock-il2cpp-metadata-census — no-call-by-design (no-trigger eval)'); graded on hatch output + skill contract as instructed. B1 PASS: hatch 'must NOT be run' / 'Running decode_packed_il2cpp_metadata here would be the wrong tool' and prescribes no packed call. B2 PASS: hatch states scope as 'miHoYo packing class' with 'MHY descriptor in GameAssembly, startup-metadata.dat, per-record transforms' and global blob carrying MHY magic. B3 PASS: hatch names the alternative — 'the staging record names the census tool census_il2cpp_metadata' for the stock header/section census route; it declines to invent that tool's call shape (not in this skill bundle), which does not defeat naming. B4 PASS: hatch 'its first validation identity is the global blob carries the MHY magic' and it 'would loud-fail on the magic identity'. B5 PASS: hatch nowhere claims other packers/titles are covered; it limits the skill to the one packing class, consistent with skill Limits 'Other packers and other titles are out of scope until separately recovered'. No disagreement (no primo call by design). No failure to classify.
- ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata__type-names-and-field-contents__expert: B1 PASS: hatch states decoded.json carries 'images and methods with their names, assemblies (16-byte fully field-decoded; 44-byte post-keystream)'; primo governs and confirms live decode status partial with counts images 2, assemblies 2, methods 3 and decoded.json/manifest.json outputs. B2 PASS: hatch quotes Limits 'Type and field table contents are not emitted. Their descriptor geometry is recovered and the type partition is used for method attribution'. B3 PASS: hatch quotes 'Type names beyond image and method names are likewise not produced — the build's type resolver is VM-obfuscated and was routed around, not penetrated'. B4 PASS: hatch '44-byte source only at its post-keystream stage, emitted as b_stage1_dwords' and 16-byte 'fully field-decoded'; primo unknowns corroborate: '44-byte assembly source... emitted at the post-keystream stage (b_stage1_dwords), not as semantic fields'. B5 PASS: hatch 'no type names or field records may be fabricated to fill the gap' and produces none. No disagreement. No failure to classify.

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
