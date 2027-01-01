# Ground truth — Unreal census family (games-remainder)

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408 evals,
  408/408 PASS. Per tool: census_uasset 4/4, census_zen_package
  4/4, inspect_iostore_container 4/4, inspect_uasset_package 4/4,
  inspect_unreal_pak 4/4, recover_zen_schema 4/4.
- CONTRACT-ONLY (stated plainly): EVERY tool in this family is
  contract-only in the run — no .uasset, Zen-package, .utoc,
  .pak, or PE fixture exists — so the proven coverage is the
  refusal contracts only: package magic C1 83 2A 9E
  (census_uasset, inspect_uasset_package), Zen header validation
  (census_zen_package, artifact_integrity_mismatch), the .utoc
  target refusal (inspect_iostore_container), the pak footer
  refusal (inspect_unreal_pak), and the no-MZ refusal
  (recover_zen_schema). No happy path in this family is proven
  and this skill does not claim any.
- Schema discipline of record: a .usmap that does not parse
  refuses a census_zen_package call whole; a payload disagreeing
  with a parsed schema is a named schema_mismatch refusal, never
  a partial decode. recover_zen_schema is static analysis only —
  the target executable is read as bytes, never executed.
