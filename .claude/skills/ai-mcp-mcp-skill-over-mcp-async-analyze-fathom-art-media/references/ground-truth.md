# Ground truth — art pack (analyze-fathom-art-media)

- Fathom eval suite (fathom-evals/1.1), art suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/art.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-art.json`): 36/36 PASS.
  Per tool: analyze_art_style 6/6, apply_style_via_lumen 3/3,
  census_media_file 6/6, discern_hand_animation 8/8, remap_palette
  12/12 (the 36th eval is the session_info roster leg).
- Ground truth frozen from probe-art/probe-art2/probe-art3/probe-art4
  (2026-12-19, fathom 0.9.9) against deterministic PNG fixtures built
  by gen_art.py (twin-generation verified): art-palette-4x4,
  art-solid, art-gradient, art-nonimage, art-misnamed.
- EXEMPTION: apply_style_via_lumen's happy path — the lumen engine is
  not provisioned in the runner sandbox (no allow_programs), so its
  3 PASS evals grade the fail-closed contracts only. No styled output
  is proven anywhere in this suite.
- FINDING ART-F1: remap_palette's mapped/unmapped counts are defined
  inconsistently across modes (nearest counts already-member pixels
  as unmapped; exact counts members as mapped); the suite's
  assertions record probed behaviour and the skill text carries it.
