# Ground truth — managed pack (inspect-fathom-managed-code)

- Fathom eval suite (fathom-evals/1.1), managed suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/managed.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-managed.json`): 15/15 PASS.
  Per tool: decode_packed_il2cpp_metadata 7/7 PASS,
  inspect_managed_assembly 7/7 PASS (the 15th eval is the
  session_info roster/discoverability leg).
- Both tools at FULL positive coverage — no contract-only exemptions.
  Fixtures: a hand-crafted minimal ECMA-335 PE (gen_managed.py) plus a
  no-CLI-header native PE; the packed decode is graded against a
  complete synthetic MHY instance forward-encoded exactly as the fathom
  module's own synthetic-fixture unit test builds it (2 images,
  3 methods, 2 assemblies, 2 pairs), with the corrupted-input leg taken
  from the packed-metadata skill's own control.
- Named limitation, not an exemption: the positive packed decode
  exercises the synthetic instance only — the packing class's one
  proven real instance (the ZZZ seat build) is seat-held and not a
  fixture; generality beyond the synthetic instance is the tool's own
  stated hypothesis. The packed decoder's 4 GiB input cap is beyond
  fixture discipline and unexercised.
