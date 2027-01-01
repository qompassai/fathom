# Ground truth — artefact gates

- Fathom eval suite (fathom-evals/1.1), core suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/core.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-core.json`): 44 evals, 41 PASS,
  3 FAIL kept as contract findings. Per tool: scan_gguf_artifact 7/7
  PASS, scan_model_artifact 6/6 PASS, scan_serve_verdict 9/9 PASS —
  including the adversarial verdict classes this skill teaches
  (template/tail MALICIOUS controls, pickle FAIL, hash-mismatch
  refusal, absent/schema/stale serve classifications).
- Live probes, 2026-12-19: `sources/core-probes.md` in the
  fathom-skill-layer record (clean GGUF → PASS/CLEAN; text-as-.gguf →
  ERROR 'Invalid GGUF magic'; safetensors → PASS; serve verdict
  VALID on the smoke artefact, INVALID/absent on a missing path).
