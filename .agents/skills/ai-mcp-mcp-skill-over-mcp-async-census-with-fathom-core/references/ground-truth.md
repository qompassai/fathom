# Ground truth — census-with-fathom-core

- Fathom eval suite (fathom-evals/1.1), core suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/core.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-core.json`): 44 evals, 41 PASS,
  3 FAIL kept as contract findings. Per tool: session_info 3/3 PASS,
  compare_artifacts 6/6 PASS, census_combined_app 4/6 (the 2 FAILs
  are kept contract findings F3 — summary locations — and F4 —
  exhaustive-overclaim — against the census's own claims, recorded in
  the suite's AUTHORED-CORE-READ.md).
- Live probes, 2026-12-19: `sources/core-probes.md` in the
  fathom-skill-layer record (session_info full-profile counts;
  combined census of the fixture app: 5 files, 4 findings, seam
  present; compare: differing pair, signed delta +16).
