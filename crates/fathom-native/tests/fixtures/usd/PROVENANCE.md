# USD census fixtures — provenance

Synthetic planted-control fixtures for `census_usd`
(`crates/fathom-native/src/usd.rs`). No corpus content: both
files encode one small stage authored for this gate.

- Authored 2026-12-28 on primo with the reference
  implementation — OpenUSD 0.26.8 as bundled in Blender 5.3.0
  (`/opt/Blender/bin/blender`, headless Python) — the same
  oracle KC6's phase-1 specimen verification used
  (KEEPER-CURE-11).
- Authored content, exactly:
  - Stage metadata: startTimeCode 2, endTimeCode 10,
    timeCodesPerSecond 24.
  - `/Root` (Xform), `/Root/Mesh` (Mesh, static `points`).
  - `/Root/Anim` (SkelAnimation): `translations` time samples
    at times 2, 5, 10 (3 samples); `rotations` time samples
    at times 2, 10 (2 samples).
- `fixture.usdc` is the stage saved as a crate layer
  (crate file version 0.8.0; 7 specs, 7 paths, 22 tokens,
  17 fields per `usddumpcrate`).
- `fixture.usdz` is the same layer as the sole entry of a
  stored (uncompressed) zip package, written by the same
  authoring script.
