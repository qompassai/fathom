# Ground truth — games census family

- Fathom eval suite (fathom-evals/1.1), games suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/games.json`,
  branch `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-games.json`): 36 evals, twin-run
  36/36 PASS. Per tool: census_game_tree 4/4, census_asset_tree 1/1,
  census_unity_media_objects 2/2, inspect_unity_bundle 4/4 —
  fingerprints exact on the Ren'Py and Unity fixtures, the asset
  classifier's five-file contract (incl. declared_size_mismatch and
  sample_too_small reasons), the harvested Maji_Iki data dir's exact
  media totals, the format-5 / non-bundle / file-target refusals,
  and declared-size discrepancy recorded as a fact, not a refusal.
- The suite file also carries one eval added after the run
  (extract_zip_archive cross-session task-flow, in the extraction
  family's ground truth) — not part of the proven 36.
- Extension (2026-12-19): `route_intake_artifact` folds into this
  skill from the games-remainder suite (fathom-evals/1.1, RUN
  2026-12-19, 408/408 PASS): 5/5 PASS — UnityFS primary (status
  complete, intake_route finding, subject hash/size exact), the
  missing-target refusal, the wrong-format honest-partial answer,
  the malformed-args refusal, and the ZIP 'unidentified' boundary.
  Twin-run diagnosis carried: this tool's retention/intake
  export_digest is NOT reproducible across identical runs (it
  incorporates run-specific state) — the route and its evidence,
  not that digest, are the stable record.
