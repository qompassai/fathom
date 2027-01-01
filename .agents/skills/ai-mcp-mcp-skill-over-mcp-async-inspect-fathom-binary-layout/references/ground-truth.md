# Ground truth — Fathom binary layout — PE directories and resources, binary layout, cross-build function matching, number conversion

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/games-remainder.json`,
  branch `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408 evals, 408/408 PASS.
  Per tool: census_pe_exception_directory 4/4, convert_number 5/5, inspect_binary_layout 4/4, inspect_pe_resources 4/4, match_functions_across_builds 4/4.
- Contract-only tools in this family (no honest positive fixture in the
  sandbox; the graded leg is the probed refusal/availability contract,
  stated in each tool's Proof section): census_pe_exception_directory, inspect_pe_resources, match_functions_across_builds.
