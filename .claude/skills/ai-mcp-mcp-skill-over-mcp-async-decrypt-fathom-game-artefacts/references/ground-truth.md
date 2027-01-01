# Ground truth — Fathom decryption — IL2CPP crypto constructions, spec-driven blob sets, XOR UnityFS sets

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/games-remainder.json`,
  branch `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408 evals, 408/408 PASS.
  Per tool: census_il2cpp_crypto 4/4, decrypt_blob_set 4/4, decrypt_xor_unityfs_set 4/4.
- Contract-only tools in this family (no honest positive fixture in the
  sandbox; the graded leg is the probed refusal/availability contract,
  stated in each tool's Proof section): census_il2cpp_crypto, decrypt_blob_set.
