# Ground truth — js pack (analyze-fathom-javascript)

- Fathom eval suite (fathom-evals/1.1), js suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/js.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-js.json`): 32/32 PASS.
  Per tool: analyze_javascript_application 3/3, census_js_bundle 3/3,
  extract_asar 4/4, inspect_asar 5/5, inspect_source_map 9/9,
  match_js_runtime_code 4/4, recover_source_map_sources 3/3 (the
  32nd eval is the session_info roster leg).
- Ground truth frozen from the probe-js probe suite (primo, fathom
  0.9.9, 2026-12-19) plus the crafted fixtures' known bytes
  (gen_js.py, twin-generation byte-identical). The source-map
  position ground truths are hand-decoded VLQ.
- Normalization note: extract_asar's manifest_sha256 is FORMAT D2
  normalized — the manifest text embeds the sandbox-absolute target
  path, so the hash is sandbox-volatile while every asserted count
  is not.
