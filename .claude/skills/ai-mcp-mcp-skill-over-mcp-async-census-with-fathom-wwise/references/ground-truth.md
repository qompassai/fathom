# Ground truth — Wwise census family

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408/408
  PASS. Per tool: census_akpk_container 4/4, census_akpk_event_graph
  4/4.
- CONTRACT-ONLY (stated plainly): BOTH tools. No Wwise AKPK fixture
  exists, so every positive leg grades the probed magic refusal:
  unsupported_target — "not a Wwise AKPK package: magic is \"FSB5\",
  not \"AKPK\"" on FSB5 bytes (the container census's message also
  routes GDPC bytes to inspect_godot_pck) — plus the missing-target,
  wrong-format, and malformed-args refusals. No package was censused
  and no event graph was produced in the proven run; the census and
  graph happy paths are stated from the live schemas only.
