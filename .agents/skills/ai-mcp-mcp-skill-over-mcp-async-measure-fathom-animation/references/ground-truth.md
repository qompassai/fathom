# Ground truth — animation measurement family

- Fathom eval suite (fathom-evals/1.1), media suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/media.json`,
  branch `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-media.json`): 60 evals, 60/60 PASS
  suite-wide. Per tool in this skill: build_video_guide 7/7,
  census_animation_techniques 5/5, measure_reference_motion 4/4,
  build_animation_rebuild_brief 4/4, compare_motion_to_bar 3/3,
  build_animation_original_brief 2/2.
- Deterministic fixtures: the synthetic clip (128x96, 10 fps, 3 s,
  white box +60 px/s, sha256 a2913d7c…) backs both the census
  (ac_bcc83b30be3e390a; document_digest path-bound and normalized
  away) and the measure (sha256:ffc3f961…; track-bearing variant
  sha256:8727e81f…). The compare matrix is the handler's own
  boundary matrix, probed live and stable across the twin-gate run
  (bar sha256:3683f695…, compare document sha256:c9053996…).
- The seeded census (ac_7259f236ceafa50e) backs both briefs:
  original brief digest e60a5689…, rebuild brief digest
  d675fae8…. The seeded ingest (vi_eb755be5a9c4916d) backs the
  guide evals: guide vg_adbdcbbe802034f0, id derived from the
  ingest document digest.
