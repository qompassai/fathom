---
name: ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full
description: Full extraction of a Unity Mono (non-IL2CPP) title beyond the census — textures/sprites to PNG, AnimationClips to JSON, VideoClips to bytes, every MonoBehaviour typetree via assembly-fed TypeTreeGenerator, ILSpy full decompile, and measured JSON data tables generated into a Rust tables module for the clean-room build. Use when a Unity Mono game's census counts exist but payloads (textures, animation, story/ScriptableObject data) are census-only or NOT-EXTRACTED.
compatibility: Requires a Unity Mono (non-IL2CPP) title holding in the isolated seat with its census of record, plus the estate extraction route named in this skill (assembly-fed TypeTreeGenerator and ILSpy decompile).
metadata:
  content_label: sfw
---

# Unity Mono full extraction (SK-0682)

Registered skill **SK-0682** (skill-trust registry build,
2026-12-20 reconciliation: originally claimed as SK-0681 by estate
corpus scan, but SK-0681 was already registry-built to
ai-mcp-mcp-skill-over-mcp-async-census-fathom-pgmmv-data). Proven on
Glory and Miserable Survivors DX (Unity 2020.3.37f1 Mono): Texture2D
668/668 (653 PNG + 15 raw), Sprite 1207/1207, AnimationClip 232/232,
VideoClip 2/2, MonoBehaviour 2948/2952 typetrees, ILSpy 595 .cs,
all data tables generated into Rust with totals verified.

## Route

1. **Seat + intake.** Copy the carrier into a fresh primo seat
   (`~/.local/share/pax/<lane>/`), hash it, extract with 7-Zip
   (`unrar` mangles Japanese filenames). Originals never modified.
2. **Census first** with fathom (`census_game_tree`,
   `census_unity_media_objects`, `census_unity_monobehaviours`,
   `inspect_managed_assembly`) — the counts of record every later
   extraction number must reconcile against.
3. **ILSpy decompile.** The estate binary is
   primo `~/.local/lib/ilspycmd/<version>/ilspycmd` (the
   `~/.dotnet/tools/ilspycmd` shim may be absent). Run foreground,
   verify the .cs tree on disk (file count + bytes) — a backgrounded
   run once reported success with no tree on disk.
4. **Payload extraction with UnityPy** (seat venv; the system
   UnityPy shim may be orphaned — `pip install UnityPy Pillow
   TypeTreeGeneratorAPI` into the seat venv). Reference:
   `references/extract_textures_anim_video.py`.
   - Texture2D → PNG via `.image`; textures whose image decode
     raises (stream-data path quirks) fall back to raw bytes +
     typetree JSON — count them separately, never as failures lost.
   - AnimationClip → `read_typetree()` JSON. VideoClip → resolved
     bytes (embedded `m_VideoData` or the external resource file).
   - AudioClip: check for a prior Owner-ruled ingest before
     re-extracting (this title's 591 clips were already in torori).
5. **MonoBehaviour typetrees** — the part that fails naively.
   Reference: `references/extract_monobehaviours_perfile.py`.
   - `obj.read()` on a MonoBehaviour fails without nodes. Parse the
     `m_Script` PPtr from raw bytes: PPtr = i32 fileID + i64 pathID;
     MonoBehaviour layout puts the script PPtr at offset 16.
   - Resolve MonoScripts **globally** (scripts live in a different
     serialized file than their behaviours), generate nodes with
     `TypeTreeGenerator.get_nodes_up(assembly, full.class.name)`
     after `load_local_dll_folder(<Data>/Managed)`. Plain
     `get_nodes` returns the wrong node shape for UnityPy's reader.
   - Write files **per source serialized file**
     (`<file>__<class>_<path_id>.json`): path_ids collide across
     `level*`/`sharedassets*` files, so class+path_id filenames
     silently overwrite (2948 objects → 2667 files in the flat pass).
   - ScriptableObjects (the `*ScrObj` classes) carry the game's
     ScriptableObject databases (e.g. `scrDatas` with `sinkaId`
     evolution maps) — grep them before deriving anything from JSON.
   - A MonoBehaviour whose generated tree still fails mid-string
     (nested `[Serializable]` data with MonoBehaviour-typed fields):
     dump `get_raw_data()` byte-exact and recover every
     length-prefixed UTF-8 string in order (i32 length, UTF-8,
     4-byte alignment). Name the structured-parse failure in the
     record; the raw blob + ordered strings are the extraction.
   - **Escalation — model-driven structured parse (amendment,
     2026-12-23, proven on this title's `PlayerScrObj`):** the raw
     fallback is not terminal. Take the field model from the ILSpy
     tree (the ScrObj class + every nested `[Serializable]` type;
     UnityEngine.Object-derived fields — MonoBehaviour,
     ScriptableObject, Sprite, controllers — serialise as PPtr =
     i32 fileID + i64 pathID; string = i32 byte-length + UTF-8 +
     align4; bool = u8 + align4; List = i32 count + items) and
     hand-parse the blob against it. Proof obligations, all four:
     (1) exact consumption of the blob; (2) round-trip — an
     independent writer re-serialises the parsed structure to
     byte-identity with the blob; (3) every PPtr resolves to an
     existing object of the expected class; (4) string-count
     reconciliation against the ordered-string recovery (the
     parser's non-empty strings are the count of record). Do NOT
     use the naive ordered-string scan as a sequence oracle: at a
     bool+align site (OnePlay=true followed by a string whose
     length low byte is a plausible character) the scan invents a
     1-char string from the length byte — demonstrated on this
     title at blob offset 6312. The scan's count can still match;
     its sequence is not evidence. Working scripts of record:
     primo seat `pixelart-glory-survivors-20261223/work-lead/`
     (`parse_playerscr.py`, `prove_parse.py`,
     `reconcile_strings.py`).
   - Empty MonoBehaviours (32-byte raw, script pid 0) are
     placeholders — count and name them, do not chase them.
6. **Tables → Rust.** Loose JSON DBs beside the assets are the
   measured data tables. Generate `tables.rs` from them (numbers
   only, generic labels) with a generator script
   (`references/gen_rust_tables.py`) and assert the totals in the
   build's validator (row counts per table, XP-curve total,
   per-id level coverage). Evolution maps come from the ScrObj
   typetrees (step 5), not the JSON DBs.
7. **Reconcile.** Every census count must equal extracted +
   named-remainder (raw fallbacks, empty placeholders, parse
   failures with their recovery). Anything less is not extraction
   complete under the RE completeness contract.

## Failure modes seen (do not re-derive)

- primo `~/.dotnet/tools/` listing can show a stale `ilspycmd`
  entry that does not exist; the real binary is under
  `~/.local/lib/ilspycmd/<version>/`.
- `cargo test` does **not** refresh the non-test release binary —
  `cargo build --release` before any demo/play run, or you will
  "verify" a stale binary and chase ghosts.
- Cross-target builds on primo need the **rustup** cargo
  (`~/.cargo/bin/cargo`) with `RUSTC_WRAPPER=` — the system cargo
  has no cross std and sccache breaks cross links.

## Guardrails

- Preconditions: the title's census counts exist and the holding is the Mono build the census describes — payload extraction against an uncensused or IL2CPP holding is a different skill's route.
- Forbidden: claiming payloads the route did not produce — a class the census counted but the extraction did not emit stays NOT-EXTRACTED, never rounded up to extracted; treating the ILSpy decompile as the original source (it is a recovery, read as one); skipping a failure mode this file names as already seen.
- Stop conditions: the census and the extraction disagree on a class or count — stop and reconcile the discrepancy before any payload is reported; or the holding proves to be IL2CPP — stop and route to the IL2CPP skills.
- Owner-escalation acts: running corpus binaries outside the isolated seat, and any use of recovered material beyond the named RE gap, stay Owner acts.

## Outputs

- Artefacts: the full extraction — textures and sprites as PNG, AnimationClips as JSON, VideoClips as bytes, every MonoBehaviour typetree payload, the ILSpy decompile, and the measured JSON data tables generated into a Rust tables module for the clean-room build.
- Homes: the extraction output tree named by the calling lane under the seat; the original holding is never modified.
- Formats: PNG, JSON, and raw bytes per artefact class; the Rust tables module as source text.
- Verification: extracted counts reconcile class by class against the census of record; every census class is dispositioned extracted or NOT-EXTRACTED by name.
- Failure output: the failing class named with its census count and the reason; no partial class is reported as complete.
