# Ground truth — apple pack (census-with-fathom-apple)

- Fathom eval suite (fathom-evals/1.1), apple suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/apple.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-apple.json`): 14/14 PASS.
  Per tool: census_apple_target 10/10 PASS, demangle_swift_symbols
  3/3 PASS (the 14th eval is the session_info roster leg).
- Ground truth frozen from the probe-apple run (2026-12-19, fathom
  0.9.9) against deterministic fixtures built by gen_apple.py
  (twin-generation verified): apple-plist-xml, apple-bplist,
  apple-keyed-archive, apple-macho-min, apple-macho-truncated,
  apple-garbage. The Mach-O fixture is hand-crafted (header + LC_UUID
  + LC_SEGMENT_64), so the Mach-O happy path is fully exercised.
- Both tools are read-class; no allow_tools entries are needed.
- Observation (not graded): demangle_swift_symbols ignores undeclared
  extra arguments despite additionalProperties:false in its schema
  (probe-apple demangle_extra succeeded); no eval encodes either
  behaviour.
