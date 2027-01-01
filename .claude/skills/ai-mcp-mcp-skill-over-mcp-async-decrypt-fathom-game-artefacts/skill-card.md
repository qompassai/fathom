# Skill Card: ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts

## Description: Decrypt protected game artefacts with fathom: census an IL2CPP crypto construction into an evidenced fathom-crypto-construction/1 spec, decrypt Rijndael blob sets under a confirmed spec, and decrypt repeating-XOR UnityFS sets with known-plaintext key recovery — every output mechanically verified before it lands. Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_il2cpp_crypto`, `decrypt_blob_set`, `decrypt_xor_unityfs_set`. Use when an IL2CPP title's asset encryption must be evidenced into a spec, a blob set must be decrypted under a confirmed spec, or a set of XOR-carried (.je-class) UnityFS bundles must be decrypted. Trigger keywords: census_il2cpp_crypto, decrypt_blob_set, decrypt_xor_unityfs_set, fathom-crypto-construction, IL2CPP crypto, Rijndael, XOR UnityFS, .je.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Decrypt protected game artefacts with fathom: census an IL2CPP crypto construction into an evidenced fathom-crypto-construction/1 spec, decrypt Rijndael blob sets under a confirmed spec, and decrypt repeating-XOR UnityFS sets with known-plaintext key recovery — every output mechanically verified before it lands.

## Requirements / Dependencies:

- fathom 0.9.9 served with the games profile (core,games)
- Targets and output directories under the server's configured target roots
- Observe/execute-class tools require allow_tools entries (default-deny)
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** A spec with complete=false is a report, never a decrypt input: feeding it to decrypt_blob_set is refused there and must not be routed around here.

**Mitigation:** The skill names this contract in the `census_il2cpp_crypto` section and grades it in this set's evals

**Risk:** An incomplete or malformed spec is a whole-call refusal naming the failing element, raised BEFORE any file is touched — there is no partial decryption under a bad spec.

**Mitigation:** The skill names this contract in the `decrypt_blob_set` section and grades it in this set's evals

**Risk:** A file whose key cannot be recovered, or whose decryption fails verification, is refused by name and written nowhere — a guessed key is never landed.

**Mitigation:** The skill names this contract in the `decrypt_xor_unityfs_set` section and grades it in this set's evals

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite games-remainder.json (fathom-evals/1.1) RUN 2026-12-19, 408/408 PASS (fathom-skill-layer record)
- skill:§`census_il2cpp_crypto`
- file:references/ground-truth.md
- skill:§`decrypt_blob_set`
- skill:§`decrypt_xor_unityfs_set`
- skill:§`census_game_tree`

## Skill Output:

**Output Type(s):** Tool envelopes (JSON): findings, coverage, and status per call, Manifests for the family's write-side verbs, where the family has them

**Output Format:** Tool envelopes (JSON); refusals, coverage, and named gaps cited from the envelope fields named in the skill

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | N/A | N/A | security N/A (no graded eval declares this signal) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | 100.0% | PASS | skill_execution (2 graded evals) |
| Effectiveness | 100.0% | PASS | goal_accuracy (1 graded eval); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 7 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__census-il2cpp-crypto__generic, ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__decrypt-blob-set__generic, ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__spec-before-target__generic, ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts__decrypt-census-no-trigger__generic |

## Skill Version: sha256:8c04de48b30f (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: grading-executor lane (Muse subagent, fan-out tranche 5) — hatch contract-level leg; primo confirmation leg via fathom 0.9.10 at /opt on primo
- Grader: grading-grader lane (Muse subagent, fan-out tranche 5, dual-basis) — provisional, no human-agreement figure on record (STANDARDS §4.3/A3); primo live result governs, hatch result contract-level
