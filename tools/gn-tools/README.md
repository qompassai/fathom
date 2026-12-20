# GN Tools — stage-1 builds (folded 2026-12-20)

Fleet home of the GN Tools programme's stage-1 builds, folded into
fathom under Owner ruling 2026-12-20 (RE gap register G-20). Both
artefacts are pure Python (stdlib only, no third-party dependencies);
they are housed here — not Cargo workspace members — following this
repo's precedent for Python tooling (`crates/fathom-intake/tools/`).
The workspace member list in the root `Cargo.toml` is unchanged.

## Artefacts

- `estate_bone_dynamics/` — estate-original Blender add-on for
  verlet bone-chain dynamics: a bpy-free simulation core (`core.py`)
  plus a thin bpy layer (`__init__.py`: chain discovery, bake
  operator `object.estate_bone_dynamics_bake`, Scene panel). Written
  against the estate's own SPEC; it reproduces nothing of the
  original GN_Tools add-on, whose mechanism was never observed by
  this build.
- `physics/` — stage-1 clean-room reproduction of the GN Bone
  solver graph mathematics recovered in `SPEC-RECOVERED.md`:
  `physics.py`, one self-contained stdlib module (frame flow,
  XPBD stretch + Local Bend, Bone Restore, safety guard,
  self/mesh contacts, wind/point forces, preset tables). The
  Blender host layer (chain capture, rig wiring, Bake /
  Return-to-Live) is deliberately not part of stage 1.

## Gates (run from the repo root)

```
python3 tools/gn-tools/tests/test_core.py tools/gn-tools
/opt/Blender/bin/blender --background --factory-startup \
    --python tools/gn-tools/tests/blender_fixture_test.py -- tools/gn-tools
python3 tools/gn-tools/physics/tests/test_physics.py
python3 tools/gn-tools/physics/tests/demo_digest.py   # twice; digests must match
```

Expected: core tests 4/4 PASS; Blender fixture bake exact (0.0
position error, 21 fcurves); physics suite 33/33 PASS; digest
`081500ae04fdf9230a8c991a19ebc17a911b186a2e8862c98600d6e9fc236b28`
identical across both digest runs.

## Records of record (hatch)

- Add-on: `~/workspace/third-party-tool-cleanroom-20261219/gn-tools/`
  (`SPEC.md`, `BUILD-RECORD.md` — file sha256s of record live there;
  the landed files match them byte-for-byte).
- Physics: `~/workspace/gn-tools-reproduction-20261219/`
  (`STAGE1-RECORD.md`; spec of record is `SPEC-RECOVERED.md` §2 in
  the gn-tools tree above).

## Residual

Stages 2–5 of the reproduction programme (soft-body wrapper,
inter-body shared XPBD world, Wave Soft Bodies, NPR perspective
lattice) remain spec-only in `SPEC-RECOVERED.md`; this fold covers
stage 1 only.
