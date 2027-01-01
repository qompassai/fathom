# Ground truth — prove-with-fathom

- Live probes, 2026-12-19 (fathom 0.9.9, primo): `sources/core-probes.md`
  in the fathom-skill-layer record — bundle export→verify round trip
  (1 member, match:true); spec_record validate on a broken fixture
  (valid:false, 4 violations) and diff (self-diff, all deltas 0).
- Known live blocker: build_reconstruction_obligation_ledger fails
  configuration_invalid under the estate's default XDG state_dir
  (dot-prefixed path element rejected by the Ghidra project locator);
  the error names the remediation (dot-free state_dir). Proof
  build/verify/delete success paths are therefore specified from the
  SPEC contract, not from a live success — stated in the skill body.
- Fathom eval suite: spec_record is in the RUN core suite (7 evals,
  6 PASS; the lifecycle eval FAILs on a fixture defect FX-SPEC-1 —
  the tool itself was proven working by a manual probe with a
  handler-shaped census). The ledger/proof tools are in the authored
  stateful suite (43 evals, NOT RUN as of 2026-12-19), which also
  records finding CORE-F12 (the eval runner's sandbox cannot
  allow-list Execute-class tools, so their positive evals cannot pass
  until the runner gains allow_tools support).
