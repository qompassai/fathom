# Ground truth — Fathom specialist analysers — Flutter AOT, BEAM, GPU code objects, Fyrox scenes, generic artefacts

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/games-remainder.json`,
  branch `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408 evals, 408/408 PASS.
  Per tool: aotopsy_analyze 4/4, blutter_analyze 4/4, inspect_artifact 4/4, inspect_beam_module 4/4, inspect_gpu_code_object 4/4, inspect_rgs_scene 4/4, jadart_decompile 4/4.
- Contract-only tools in this family (no honest positive fixture in the
  sandbox; the graded leg is the probed refusal/availability contract,
  stated in each tool's Proof section): aotopsy_analyze, blutter_analyze, inspect_beam_module, inspect_gpu_code_object, jadart_decompile.
