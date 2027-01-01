# Touch map — ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full (SK-0682)

Everything this skill touches, by surface. Authored 2026-12-23
(between-games pass); the skill's three reference scripts are
listed with their roles.

## Tools / MCP surface

- **fathom** (install of record primo `/opt/fathom`) —
  step-2 census: `census_game_tree`,
  `census_unity_media_objects`, `census_unity_monobehaviours`,
  `inspect_managed_assembly`. Those counts are the
  reconciliation baseline for the whole route.
- **ILSpy** — estate binary primo
  `~/.local/lib/ilspycmd/<version>/ilspycmd` (the
  `~/.dotnet/tools/ilspycmd` shim may be absent or stale —
  SKILL.md § Failure modes). Foreground runs only; the .cs
  tree is verified on disk.
- **UnityPy + TypeTreeGeneratorAPI + Pillow** — seat venv
  (the system UnityPy shim may be orphaned; install into the
  seat venv per SKILL.md step 4).
- **7-Zip** — carrier extraction (unrar mangles Japanese
  filenames).

## Reference scripts (this skill's `references/`)

- `extract_textures_anim_video.py` — step 4: Texture2D ->
  PNG (raw-byte + typetree fallback for decode failures),
  AnimationClip -> typetree JSON, VideoClip -> bytes.
- `extract_monobehaviours_perfile.py` — step 5: per-file
  MonoBehaviour typetree pass; writes
  `extracted/monobehaviours-perfile/<file>__<class>_<pathid>.json`.
- `gen_rust_tables.py` — step 6: JSON DBs -> `tables.rs`;
  the SINKA evolution map is folded from the WeaponScrObj
  dumps in `monobehaviours-perfile/` (cured 2026-12-23: it
  previously read a `monobehaviours-tt2/` directory no
  shipped pass produces, silently yielding an empty map).

## Proving corpus of record

- Glory and Miserable Survivors DX (Unity 2020.3.37f1 Mono):
  Texture2D 668/668 (653 PNG + 15 raw), Sprite 1207/1207,
  AnimationClip 232/232, VideoClip 2/2, MonoBehaviour
  2948/2952 typetrees (+4 named failures), ILSpy 595 .cs /
  2,077,803 B, AudioClip 591 counted not re-extracted
  (prior torori ingest). Verification bundle of record:
  hatch
  `~/workspace/pstack-verification-20261221/rollout/batch-57/08-unity-mono-full/`.

## Seats and writes

- Work happens in a fresh primo seat
  (`~/.local/share/pax/<lane>/`) on a hashed copy; originals
  are never modified. Outputs land in the seat's `extracted/`
  tree and the clean-room build's `src/tables.rs`.
