# Ground truth — Unity census family (games-remainder)

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408 evals,
  408/408 PASS. Per tool: census_addressables 4/4,
  census_il2cpp_metadata 4/4, census_unity_monobehaviours 4/4,
  census_unityfs_clips 4/4, expand_unity_monobehaviours 4/4.
- Happy-path proven on the harvested Fixture_Data directory:
  census_unity_monobehaviours (status complete,
  unity_monobehaviour_census finding), census_unityfs_clips
  (coverage ledger exact), expand_unity_monobehaviours (status
  partial, unity_monobehaviour_expansion finding).
- CONTRACT-ONLY (stated plainly): census_addressables and
  census_il2cpp_metadata have NO fixture in the suite — no
  Addressables catalog (catalog.bin/catalog.json) and no
  global-metadata.dat exists — so their proven coverage is the
  refusal contracts only (missing-catalog
  artifact_integrity_mismatch; directory-target and truncated-file
  refusals). Their happy paths are unproven and this skill does
  not claim them.
- Shared adversarial contracts, all PASS: missing target →
  target_unavailable whole-call refusal; file handed to a
  directory census → invalid_request; empty args → invalid_request
  naming the missing `target` argument.
