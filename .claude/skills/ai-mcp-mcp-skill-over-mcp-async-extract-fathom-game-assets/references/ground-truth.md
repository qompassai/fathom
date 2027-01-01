# Ground truth — game asset extraction family

- Fathom eval suite (fathom-evals/1.1), games suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/games.json`;
  results `evals/results/2026-12-19-0.9.9-games.json`): 36 evals,
  twin-run 36/36 PASS. Per tool: extract_unity_bundle 2/2,
  extract_unity_payloads 1/1, extract_unity_audio_clips 1/1,
  decode_unity_textures 1/1, extract_zip_archive 5/5 in the run,
  normalize_asset_tree 2/2.
- Two of these are EXEMPTION CONTRACT evals (GAMES-SLICE §2.10 /
  §2.14): decode_unity_textures proves the
  resource_unavailable-by-name disposition (the harvested texture's
  .resS was not harvested) and extract_unity_audio_clips proves
  graceful zero-clip completion — the decode-positive and
  clip-bearing evals land with the games-remainder tranche, and
  this skill claims only the contracts the run proved.
- extract_zip_archive's sixth suite eval (cross-session task-flow
  collection, seed battery T3 landed as an eval) was added to the
  suite AFTER the 36-eval run and is unproven until the eval
  programme runs it; the five run evals cover the extraction,
  CRC, zip-slip, truncated-directory, and unsupported-method
  contracts.
- ZIP ground truth is F2: per-entry SHA-256 equal to known content
  hashes, entries verified against central-directory size + CRC-32
  before landing.
