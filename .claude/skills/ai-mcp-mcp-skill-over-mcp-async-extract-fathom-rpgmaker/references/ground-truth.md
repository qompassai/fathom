# Ground truth — RPG Maker extraction family

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408/408
  PASS. Per tool: extract_rpgmaker_mv_audio 4/4 (fixture: entries 1,
  bytes_written 53, key_source system_json, status partial),
  extract_rpgmaker_mv_images 4/4 (entries 1, bytes_written 67,
  PNG signature/IHDR verified per row), extract_rpgmaker_mv_event_graphs
  4/4 (graphs 1, commands 4, mapped_percent 100.0, title
  'Fixture Quest').
- CONTRACT-ONLY (stated plainly): inspect_rgss_archive 4/4 and
  extract_rgss_archive 4/4 prove the unsupported_target
  RGSSAD-signature refusal — no RGSSAD fixture exists, so no archive
  was censused or extracted. extract_rpgmaker_mv_data 4/4 proves the
  unsupported_target refusal naming the missing data/compressed
  directory — the decompression happy path is unproven.
