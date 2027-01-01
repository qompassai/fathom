# Ground truth — RPG Maker MV conversion family

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408 evals,
  408/408 PASS. Per tool: convert_mv_desktop 4/4 (real conversion on
  the rpgmaker-mv fixture: status complete, nw_version 0.82.0,
  payload copied), transcode_mv_audio 4/4 (www-root leg: the
  fixture's zero-.rpgmvo tree yields total_rpgmvo 0 /
  transcoded_ok 0, status complete).
- CONTRACT-ONLY (stated plainly): convert_mv_android 4/4 proves the
  provider_unavailable refusal (gradle unprovisioned in the sandbox)
  on a valid MV tree — no APK or boot was produced. verify_mv_desktop
  4/4 proves the target_unavailable spawn refusal (no built NW.js
  runtime in the fixture tree) — no AE verdict was produced.
- Twin-run diagnosis (suite D2): the retention finding's
  export_digest and the elapsed_s facts of convert_mv_desktop /
  transcode_mv_audio are run-specific and were scrubbed in grading;
  they are cited nowhere as identity.
