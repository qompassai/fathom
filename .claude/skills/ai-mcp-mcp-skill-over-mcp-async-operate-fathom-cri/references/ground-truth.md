# Ground truth — CRI family

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408/408
  PASS. Per tool: census_cri_acb 4/4, extract_cri_acb 4/4,
  census_cri_usm 4/4, demux_cri_usm 4/4, repair_cri_usm_vp9 4/4.
- CONTRACT-ONLY (stated plainly): ALL FIVE tools. No CRI @UTF (ACB)
  or CRID (USM) fixture exists in the fixture tree, so every
  positive leg grades the probed refusal: artifact_integrity_mismatch
  — "target does not start with the CRI @UTF magic" (ACB tools) /
  "missing CRID container header" (USM tools) — plus the
  missing-target, wrong-format, and malformed-args refusals. No cue
  sheet was censused, no AFS2 stream extracted, no USM demuxed, and
  no VP9 stream repaired in the proven run; the happy paths are
  stated from the live schemas only.
