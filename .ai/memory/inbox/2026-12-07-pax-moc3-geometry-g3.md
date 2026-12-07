# moc3 geometry + draw order in census_cubism_model (G3)

Date: 2026-12-06 (PT). Branch: `pax/fathom-moc3-geometry-20261206`
off remote main `3c21c7d`. Record of record:
`~/workspace/extraction-creation-skills-20261206/C2.md`.

- `census_cubism_model` now parses drawable geometry (entries
  35–48, 68–71, 78–80) and the draw-order group table
  (entries 81–87) per the OpenL2D section map as implemented
  by the estate's lumen moc3 parser, version 5 only.
- Geometry publishes only when all count identities
  reconcile; entry-39 parent table is cross-checked against
  the scan-attributed parent table. Failures record
  "drawable geometry" / "draw order" unknowns, separately.
- `spec.rs` emits its G3 unknown only when the census lacks
  `draw_order_groups`.
- Verification: independent Python diff harness (own builder
  + reader) 10/10 incl. planted controls P1–P3; workspace
  tests 1366/0; clippy workspace clean. The 9-model /
  113-check ground-truth corpus lives on primo and was NOT
  re-run from this seat (primo SSH unreachable) — corpus
  re-verification is HELD-UNTESTED, named in C2.md.
