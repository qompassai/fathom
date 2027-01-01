# Ground truth — archive inspection family

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408/408
  PASS. Per tool: inspect_archive_container 4/4 and
  inspect_zip_archive 4/4 ran against the F2 ground-truth ZIP
  (625 B, sha256 449d4649...): status complete, exhaustive coverage,
  format zip, entries 3, total_uncompressed_bytes 1053 (zip64 false
  on the router leg).
- CONTRACT-ONLY (stated plainly): inspect_rar_archive 4/4 and
  extract_rar_archive 4/4 prove the unsupported_target
  RAR-signature refusal ("no RAR4/RAR5 signature in the first
  1 MiB...") — no RAR fixture exists, so no header walk ran and no
  stored entry was extracted in the proven run; the rar_codec_unsupported
  per-entry disposition is stated from the live schema.
- The extraction sibling: extract_zip_archive's own ground truth
  (F2 per-entry SHA-256, CRC-32 verified before landing) lives in
  the games extraction family's ground-truth.md and is cross-referenced,
  not restated.
