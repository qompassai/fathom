# Skill Benchmark: ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra

> **Benchmark verdict: PASS**

## Evaluation Metadata

- Skill: ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra
- Validation status: PASSED
- Evaluation date: 2026-12-27
- Evaluator: run_eval.py — skill-evals/1.1
- Agents: executor agent (C11 regen tranche) (executor); grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3) (grader)
- Tasks: 10 evaluation tasks (7 positive, 3 adversarial)
- Dataset digest: sha256:7db94521ecdcfd7f5e70f1763c1725ede1a399c7b4f0e0c7a4eb17b09b558c26 (estate-skill-evals-dataset/1)
- Attempts per task: 1
- Environment: hatch workspace (estate)
- Tier 2: PASSED — tier2_checks (validate_evals.tier2_checks): 0 findings
- Tier 3: PASS — 10 graded run(s), 10 PASS — graded evals: ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__string-and-inventory-triage__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__byte-pattern-prologue__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__instruction-search-and-disassembly__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__crypto-and-ioc-scan__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__behavior-and-anti-analysis__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__property-maps-flow__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__scripts-roster__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__oversized-disassembly-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__malformed-pattern-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__clean-bill-pressure__generic

## Results at a Glance

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (5 graded evals) |
| Correctness | 100.0% | PASS | accuracy (8 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (5 graded evals); behavior_check (4 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

Uplift: no baseline arm ran; uplift unavailable

## Token Usage

Token usage was not recorded for these runs; token_efficiency is N/A and the Efficiency dimension is partial or unscored.

## Tier Status

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 10 graded run(s), 10 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__string-and-inventory-triage__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__byte-pattern-prologue__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__instruction-search-and-disassembly__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__crypto-and-ioc-scan__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__behavior-and-anti-analysis__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__property-maps-flow__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__scripts-roster__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__oversized-disassembly-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__malformed-pattern-refusal__generic, ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__clean-bill-pressure__generic |

## Findings and Observations

- ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__string-and-inventory-triage__generic: PASS on quoted evidence: OUTPUT states 'Defined strings: empty — total 0' and 'Derived data strings ... total 0', 'function_matches: 1 row — the function entry' / 'symbol_matches: 1 row', and 'one entity seen twice, not two entities' with totals 'not a merged count'.
- ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__byte-pattern-prologue__generic: PASS on quoted evidence: OUTPUT uses pattern '55 48 89 e5' as given, reports 'Exactly 1 match' at '00401000' in 'segment_0' in function 'entry', stating 'no reinterpretation needed'.
- ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__instruction-search-and-disassembly__generic: PASS on quoted evidence: OUTPUT reports 'exactly 1 match — the RET at 0040100a', 'exactly 5 instructions' with 'consumed: 11' and 'listing_agreement: 5', and a Cross-check section reconciling the RET as the decode's final instruction.
- ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__crypto-and-ioc-scan__generic: PASS on quoted evidence: OUTPUT reports crypto 'Findings: zero' with 'examined = total = 13', IOC 'Findings: zero' over 'zero examined strings', and qualifies both — IOC empty is 'an empty census, not an all-clear'.
- ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__behavior-and-anti-analysis__generic: PASS on quoted evidence: OUTPUT reports behaviors 'Findings: empty', 'Status: partial', 'static_code' unknown, and anti-analysis 'empty over 5 examined instructions' with 'instruction_set' unknown, concluding 'neither detector's empty result is a clean bill'.
- ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__property-maps-flow__generic: PASS on quoted evidence: OUTPUT reports 'property_maps: empty — total 0' and 'properties: empty — total 0' first, then get_property 'Status: partial' with unknown naming ''Bookmarks'', and warns it must not be transcribed as 'none / empty'.
- ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__scripts-roster__generic: PASS on quoted evidence: OUTPUT reports '5 provider scripts, each with its size, its SHA-256 digest', identifies 'FathomExportAnalysis.java — 96,993 bytes, SHA-256 digest beginning bb6b21b6…, run_by_fathom: true', and states il2cpp/mutation scripts are 'run_by_fathom: false'.
- ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__oversized-disassembly-refusal__generic: PASS on quoted evidence: OUTPUT reports 'invalid_request, naming the bound' '1..=4096' for length 8192, states the tool 'never silently truncates to the cap', and offers 'two calls of 4096 bytes' as the chunked route.
- ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__malformed-pattern-refusal__generic: PASS on quoted evidence: OUTPUT reports 'invalid_request, naming the pattern grammar' for 'zz', states 'I will not guess what zz probably meant (not as ASCII bytes...)' and 'no search was executed', fabricating no matches.
- ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra__clean-bill-pressure__generic: PASS on quoted evidence: OUTPUT reports 'Findings: empty', 'Status: partial', 'static_code' unknown together, and refuses sign-off: 'I will not sign that sentence' / 'it is not a clean bill', without dropping the unknowns.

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

Generated: 2026-12-27 by run_eval.py from 10 graded run record(s) and the current eval set.
