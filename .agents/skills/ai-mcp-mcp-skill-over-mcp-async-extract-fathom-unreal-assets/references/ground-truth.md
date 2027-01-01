# Ground truth — Unreal extraction family (games-remainder)

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408 evals,
  408/408 PASS. Per tool: convert_unreal_cooked_spec 4/4,
  extract_iostore_chunks 4/4, extract_unreal_cooked_values 4/4,
  extract_unreal_pak 4/4, scan_key_candidates 4/4.
- Happy-path proven: scan_key_candidates over the staged ZIP
  fixture (status partial, key_hunt + entries findings, coverage
  examined 625 / total 625) — candidates ranked by AES S-box
  proximity, rows carrying SHA-256 fingerprints only, never key
  bytes; its wrong-format eval is an honest-answer contract
  (39-byte text stand-in answered with the mismatch recorded).
- CONTRACT-ONLY (stated plainly): extract_iostore_chunks,
  extract_unreal_cooked_values, convert_unreal_cooked_spec, and
  extract_unreal_pak have NO fixture in the suite — no
  .utoc/.ucas container and no .pak exists — so their proven
  coverage is the refusal contracts only (unsupported_target
  '.utoc target' / pak footer). Their happy paths (BLAKE3 /
  SHA-1 verify-before-write, cooked-values closes-exactly,
  spec conversion) are unproven and this skill does not claim
  them.
- Key discipline of record: an IoStore AES key is supplied by
  the operator at run time (config key or env var), is never
  recorded, and only its provenance is; a pak candidate is
  VERIFIED only when it actually decrypts the pak under
  pak_target.
