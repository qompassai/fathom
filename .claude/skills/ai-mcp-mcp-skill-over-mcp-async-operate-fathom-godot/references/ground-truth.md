# Ground truth — Godot family (games-remainder)

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408 evals,
  408/408 PASS. Per tool: census_godot_project 4/4,
  decode_godot_save 4/4, decode_godot_textures 4/4,
  extract_godot_pck 4/4, inspect_godot_pck 4/4,
  transcode_godot_audio 4/4.
- Happy-path proven on the godot-project fixture:
  census_godot_project (status complete) and
  transcode_godot_audio (status complete). decode_godot_save's
  primary is an honest-answer contract: the text stand-in is a
  ConfigFile-shaped input, answered complete with coverage
  examined 1 / total 1 and the mismatch recorded in findings.
- HONEST-ZERO (stated plainly): decode_godot_textures' ctex run
  accounted 0 textures (status partial, coverage examined 0 /
  total 0, exhaustive true) — the decode-positive PNG path is
  unproven by this run and this skill does not claim it.
- CONTRACT-ONLY (stated plainly): inspect_godot_pck and
  extract_godot_pck have NO fixture in the suite — no GDPC
  archive exists — so their proven coverage is the GDPC-magic
  refusal (unsupported_target, 'missing GDPC magic') only. Their
  MD5-verified happy paths are unproven and this skill does not
  claim them.
- Composition: this family's legs are chained end to end by
  `ai-mcp-mcp-skill-over-mcp-async-run-godot-pipeline`; the
  per-tool contracts above are what that composition verifies.
