---
name: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-srpg-studio
description: >-
  Extract SRPG Studio (SapphireSoft) games: recover the per-game 16-byte
  resource key from environment.evs (XOR mask + RC2-CBC under MD5 of the
  "_du" key material), decrypt every .srk resource with RC4/MD5(key), unpack
  data.dts (SDTS: 168-byte header, 36 section offsets, plaintext script
  section, Project.srpgs decrypted with the >=1.301 "_dynamic"
  WinCrypto-truncated key whose first 16 plaintext bytes cross-verify the
  EVS key), carve runtime.rts (SRTS) stock assets, and census the result per
  directory against the holding's file census. Use when a title's engine
  reads SRPG Studio, its files are data.dts/runtime.rts/.srk, or an SRPG
  Studio extraction must be closed. Trigger keywords: SRPG Studio, SDTS,
  SRTS, srk, environment.evs, data.dts, Project.srpgs, srpg-tools. Do not
  use for any other engine's archives — this is the SRPG Studio scheme only.
metadata:
  origin_lane: pixel-art-re-20261220 dominant-tale lane
  content_label: nsfw
  covers_tools:
    - "srpg-tools (Rust, seat/fleet instrument of record)"
    - "srpg_extract.py (EVS/RC2 companion, same bundle)"
  generated_from: Dominant Tale v0.9 full-RE lane 2026-12-20 (TOOLING-GAP-62-1 discharge) + cleanroom RECORD 2026-12-05
allowed-tools: Read Bash
compatibility: >-
  Requires an SRPG Studio title tree (data.dts / runtime.rts / .srk / environment.evs) and the srpg-tools Rust instrument of record (with the srpg_extract.py companion) on the machine holding the tree.
---

# SRPG Studio extraction — EVS key recovery, SRK/DTS/RTS decryption, verified census

> The SRPG Studio crypto layer is a stock engine scheme with one per-game
> secret (the 16-byte resource key). Every layer below was proven end to
> end on Dominant Tale v0.9 (SRPG Studio 1.324) on 2026-12-20: 2,593/2,593
> .srk decrypted with recognised magics, per-directory counts reconciling
> exactly with the independent holding census; 272 scripts extracted;
> Project.srpgs (20,489,185 B) decrypted and byte-identical across the
> independent Python and Rust implementations. Do not re-derive the
> scheme from scratch; start here.

## Key recovery (environment.evs)

1. XOR the first 16 bytes of `environment.evs` with the constant mask
   `54 94 C1 58 F4 4C 92 1B AD E0 9E 3A 49 D1 C9 92`.
2. RC2-CBC-decrypt the whole file, key = MD5 of `"_du"` encoded UTF-16LE
   (6 bytes), effective key length 128, zero IV. (This is the estate
   Python companion `srpg_extract.py` — PyCryptodome ARC2.)
3. Plaintext bytes `[16:32]` are the per-game 16-byte resource key.
   Cross-check: those bytes must equal the first 16 bytes of the
   decrypted Project.srpgs (step below). If they differ, stop — the
   derivation is wrong for this version.

## Resource decryption (.srk and DTS-embedded resources)

RC4, key = MD5(resource_key) digest used directly as the RC4 key.
Decrypt the whole file; classify by magic (PNG/JPEG/Ogg/MP3/WAV).
A correct key yields ~100% magic-recognised output; entropy ~8.0 input
becomes structured output. Dominant Tale: 2,545 PNG + 22 JPEG + 26 MP3.

## data.dts (SDTS)

- Header 168 B: magic `SDTS`, u32 encrypted flag, u32 version (e.g.
  1324), u32 loadRuntime, u32 presentSegments, u32 project offset
  (relative to byte 168), then 36 u32 section offsets (relative to 168)
  in the fixed order: 16 Graphics entries (mapchip, charchip, face,
  icon, motion, effect, weapon, bow, thumbnail, battleback, eventback,
  screenback, worldmap, eventstill, charillust, picture), 15 UI
  entries, Audio/music, Audio/sound, Fonts, Video, Script.
- Resource section: u32 group count, group offsets; group = u32-length
  UTF-16LE name (length includes NUL), u64 group id, u32 resource
  count, u32 lengths, payloads (RC4 above when encrypted). A title may
  ship all resources as loose .srk and zero embedded resources — that
  is a valid empty result, not a parse failure.
- Script section (last): u32 count; per script u32-length UTF-16LE
  path, u32 length, UTF-16LE body (trailing 2-byte pad in both
  lengths). Scripts are plaintext even in encrypted archives.
  Materials may follow the scripts.
- Project.srpgs: tail from the project offset. For version >= 1301,
  decrypt with RC4/MD5(K) where K is the WinCrypto-truncated
  `"_dynamic"`: CryptDeriveKey semantics copy only `length()` bytes
  of the UTF-16LE wide string, i.e. K = `5F 00 64 00 79 00 6E 00`
  (8 bytes) — the full 16-byte UTF-16LE encoding is WRONG and yields
  garbage. First 16 plaintext bytes = the resource key (cross-verify
  against EVS). The .srpgs internal database grammar is not parsed by
  any reference tool; extraction closes at the decrypted blob plus a
  UTF-16LE string census (Dominant Tale: 31,853 runs >= 4 chars,
  23,751 containing Japanese).

## runtime.rts (SRTS) and sidecars

runtime.rts carries stock engine assets (not title content). Its
section grammar differs from SDTS; the proven route is signature
carving (PNG IEND-terminated; Dominant Tale: 1,329 PNGs carved).
`system.dat` is a 24 B `SDAT` header. `game.ini` is plaintext.
`language.dat` (localization) resisted all three era keys on
1.324 (RC4/MD5 over the EVS key, "_dynamic", "keyset") — treat as a
named residual for >=1.308-era titles, do not silently skip it.

## Era keys (WinCrypto truncated forms)

- Very old: `"_dummy"` truncated to 6 bytes, RC2.
- Old: `"keyset"` truncated to 6 bytes, RC4.
- >= 1.301: `"_dynamic"` truncated to 8 bytes, RC4 (project data);
  resources use the per-game EVS key.

## Gates

- Per-directory extracted counts reconcile with an independent
  `find` census of the holding (Dominant Tale reconciled exactly:
  eventback 1015, motion 643, charchip 525, charillust 93, face 92,
  icon 49, effect 42, mapchip 42, eventstill 29, weapon 27,
  battleback 3, bow 6, music 26, screenframe 1 = 2,593).
  (The screenframe row was missing from this list as first
  written — the listed rows summed to 2,592 against the stated
  2,593; the batch-57 drive located the missing .srk in
  `screenframe`. Corrected 2026-12-23, between-games pass.)
- Two independent implementations (Python + Rust `srpg-tools`) produce
  byte-identical Project.srpgs; `srpg-tools dts` prints
  `project_key_crossverify=true`.
- `srpg-tools` unit tests (MD5/RC4 vectors against hashlib /
  PyCryptodome ground truth) pass; census subcommand reproduces the
  holding file/byte totals.

## Provenance discipline

Reference format research (SRPG-ToolBox, SRPGStudioReverseTools) was
read as text only in an isolated seat and never executed; both estate
implementations are clean-room from the format facts. Originals are
never modified: work on a seat copy only.

## Outputs

- **Artefacts:** the decrypted resource set, the extracted scripts, the decrypted Project.srpgs, and the per-directory census of the result.
- **Homes:** the seat/holding home named by the commissioning lane; the original title tree is never modified.
- **Formats:** resources in their native formats classified by magic; the census as a per-directory count table in the lane record.
- **Verification:** the EVS key cross-verifies against the first 16 plaintext bytes of Project.srpgs; decrypted files carry recognised magics; per-directory counts reconcile exactly with the holding's independent file census.
- **Failure output:** a per-file or per-directory mismatch naming the count or magic that failed — extraction is not closed over a mismatch.
