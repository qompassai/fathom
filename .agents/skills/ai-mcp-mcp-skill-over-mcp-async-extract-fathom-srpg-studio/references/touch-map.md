# Touch map — ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio (SK-0676)

Everything this skill touches, by surface. Authored 2026-12-23
(between-games pass) — the skill shipped with an empty
`references/`; this map records the homes its prose names.

## Instruments of record

- **`srpg-tools`** (Rust) — the fleet instrument of record:
  DTS/SRK decryption, `srpg-tools dts` printing
  `project_key_crossverify=true`, MD5/RC4 unit vectors, census
  subcommand. (At the batch-57 drive, 2026-12-22, the binary
  was absent on hatch and primo and the drive used the Python
  companion route; the byte-identical gate was recorded
  NOT RUN, cause class missing-precondition.)
- **`srpg_extract.py`** — the estate Python companion
  (PyCryptodome ARC2 for the EVS RC2-CBC leg), same bundle as
  the skill's origin lane (pixel-art-re-20261220
  dominant-tale lane).

## Artefacts read (seat copies only — originals never modified)

- `environment.evs` — per-game resource key recovery.
- `data.dts` (SDTS), `runtime.rts` (SRTS), loose `.srk`
  resources, `system.dat`, `game.ini`, `language.dat`
  (named residual on >=1.308-era titles).

## Proving corpus of record

- Dominant Tale v0.9 (SRPG Studio 1.324), extracted
  2026-12-20: 2,593/2,593 .srk decrypted (per-directory
  census in SKILL.md § Gates, incl. screenframe 1),
  1,329 runtime.rts PNGs carved, Project.srpgs
  20,489,185 B byte-identical across both implementations.
  Verification bundle of record: hatch
  `~/workspace/pstack-verification-20261221/rollout/batch-57/06-extract-srpg/`.

## Research provenance

- SRPG-ToolBox and SRPGStudioReverseTools were read as text
  only in an isolated seat and never executed; both estate
  implementations are clean-room from the format facts.
