---
name: ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-pgmmv
description: >-
  Decrypt and extract Pixel Game Maker MV (PGMMV / AGTK) "enc" resources:
  recognise the enc framing, unwrap the wrapped key in
  Resources/data/info.json (Weakfish-CBC under the fixed IV, NUL padding
  stripped), take the Weakfish-CBC short-key path at 8 bytes or under and
  the Twofish-CBC length-XOR subkey path above it, decrypt the whole tree,
  and verify every output by magic and parse controls with a twin-run
  identical manifest. Use when a PGMMV/AGTK title's files start with "enc",
  its project.json or plugins are unreadable, or a PGMMV extraction must be
  closed. Trigger keywords: PGMMV, AGTK, enc framing, Weakfish, Twofish,
  info.json key, pgmm_decrypt, Pixel Game Maker MV. Do not use for censusing
  an already-decrypted project.json (that is the PGMMV census skill) or for
  any other engine's encryption.
metadata:
  origin_lane: pixel-art-re-20261220 agnietta lane
  content_label: nsfw
  covers_tools:
    - "fathom decrypt_pgmmv_resources"
    - "pgmm_decrypt (seat instrument of record)"
    - "fathom census_pgmmv_project"
    - "fathom census_game_tree"
    - "fathom census_audio_tree"
  generated_from: STATIC-KEY-DERIVATION-20261205 (EB-3/EB-4 terminal states) + Agnietta and The Agnietta RECORDs, 2026-12-20
allowed-tools: Read Bash
compatibility: >-
  Requires a PGMMV/AGTK title tree carrying enc framing and either the fathom MCP server on primo or the pgmm_decrypt seat instrument of record.
---

# PGMMV enc decryption — wrapped key, Weakfish/Twofish CBC, verified extraction

> The PGMMV enc layer is a stock engine scheme, not a per-title cipher.
> Every PGMMV title in the programme that carried this framing opened
> statically with the same route: Agnietta (2,025 files), The Agnietta
> (2,273 files), Boragon Doll (487 files) — each 0 failures, each
> twin-run byte-identical. The earlier lanes' failure is also of
> record: they tried the raw info.json bytes as a key against
> AES/XXTEA/RC4/EVP and never tried the wrap or Twofish. Do not repeat
> that search; start from the scheme.

## The scheme of record

- **Framing**: bytes 0–2 are `enc`, byte 3 is the final-block padding
  count, plaintext length = `size − 4 − byte3`, and the payload is a
  16-byte-block CBC stream. `(size − 4)` divisible by 16 is the quick
  structural check.
- **Fixed IV**: `A047E93D230A4C62A744B1A4EE857FBA` for both the unwrap
  and the resource decryption.
- **The key is wrapped**: the `key` field of `Resources/data/info.json`
  base64-decodes (16 bytes for an 8-byte operative key; longer wraps
  for longer keys) to a Weakfish-CBC ciphertext under the fixed IV.
  Decrypting it yields the entered key string, NUL-padded. The
  operative key is the unwrapped string **with padding stripped** —
  padded forms fail, verified by a recorded failed first attempt.
- **Weakfish** is the engine's fixed keyless rotate permutation used
  as the CBC block transform on the short-key path.
- **Path selection**: operative key ≤ 8 bytes → Weakfish-CBC directly.
  Longer → Twofish-CBC with a per-file subkey derived by XOR-ing the
  plaintext length (little-endian) into the key's first bytes, with a
  0x00 result byte replaced by 0x01.
- **Coverage varies by build**: one build may enc-frame only plugins
  and images while audio stays plaintext (Agnietta v1.0.5), and a
  later build of the same title may enc-frame everything including
  all audio (The Agnietta v1.0.6). Census the actual framing per file;
  never assume a sibling build's coverage.

## The workflow

1. **Census first**: run fathom `census_game_tree` and
   `census_pgmmv_project` over the seat copy (never the original).
   Prove the deny-config refusal before any allow run, per fathom
   discipline. Count enc-framed files by the `enc` magic, not by
   extension.
2. **Locate the wrapped key** at `Resources/data/info.json`, field
   `key`. Record the locator only (`key_source: info.json`). Key
   material is seat-held, mode 600, and is never written into a
   record, a skill, a log, or a manifest — record its sha256 only.
3. **Unwrap**: base64-decode, Weakfish-CBC decrypt under the fixed IV,
   strip NUL padding. Record the operative key length and its sha256;
   the length alone selects the path (step 4).
4. **Decrypt the tree** with fathom's `decrypt_pgmmv_resources`
   (fleet home, landed 2026-12-20 by the Boragon Doll lane on branch
   `pax/fathom-pgmmv-decrypt-20261220`: target = the Resources tree,
   output_dir = the decrypted tree; it derives and proves the key
   before touching any file, verifies every plaintext by class —
   PNG/GIF/Ogg/RIFF magic, full JSON parse, UTF-8 for JS — refuses
   failures by name, and writes the deterministic
   `pgmmv-decryption-manifest.json`; Boragon Doll gate: 487
   decrypted / 93 carried / 0 refused through the verb, byte-identical
   to the seat extraction) or with the seat instrument of record
   (`pgmm_decrypt` in the static-key-derivation seat; the clean-room
   reference implementation lives with the Agnietta closure build):
   short-key path or Twofish length-XOR subkey path per file.
   Plaintext files carry over byte-identical.
5. **Verify every output**: PNG/OGG/JPG magic on every media file,
   `project.json` parses, every plugin reads as complete JavaScript
   source with a clean ending. Any failure is named per file; a
   partial extraction is not an extraction.
6. **Twin-run**: run the decryption twice from the pristine seat copy
   and compare manifests. Byte-identical manifests are the gate; a
   differing manifest means the run is not deterministic and the
   extraction is not closed.
7. **Re-run dependent sweeps** over the opened layer (for example a
   title's Amendment #1 toy-use sweep): a determination made while
   the layer was sealed carries a caveat until the sweep is re-run
   over the decrypted content.

## Failure modes and near misses

- **Raw key as key**: using the base64-decoded info.json bytes
  directly, in any cipher, opens nothing. The wrap is the scheme.
- **Padded key**: the unwrapped bytes with NUL padding kept fail on
  both paths. Strip first, then measure length.
- **Wrong cipher family**: AES in any mode, XXTEA, RC4, and EVP
  derivations were all attempted and scored zero against this scheme
  before it was identified. The block transform is Weakfish/Twofish.
- **The shared first block is not XDR**: plugins sharing the 16-byte
  source opening `(function(){\n    ` share their first ciphertext
  block under CBC with a fixed IV. An early record read those bytes
  as a SpiderMonkey XDR magic; that reading is struck of record. A
  shared first block across files is CBC evidence, not a format.
- **Encrypted-tree audio census**: fathom's audio census on an
  enc-framed tree correctly reports codec/duration unknown. That is
  expected behaviour on encrypted input, not a tooling gap; measure
  durations on the decrypted tree.
- **Assuming the transform is per-title**: identical files produce
  identical bytes and the scheme is constant across titles. Derive
  each title's own wrapped key (lengths differ: 8 bytes, 11 bytes,
  17 bytes across the three closed titles) and reuse the scheme.

## Proof

- EB-3 Agnietta: 2,025/2,025 enc files decrypted, 0 failures;
  2,035 PNG + 256 OGG magic-valid; twin-run manifest sha256
  `818292fc…`. Record: hatch
  `~/workspace/originals-cleanroom-programme-20261204/agnietta/RECORD.md` §10.
- The Agnietta: 2,273/2,273, 0 failures; 2,123 PNG + 275 OGG + 1 JPG
  magic-valid; twin-run manifest sha256 `51a0d92c…`. Record §2 of its
  RECORD.md in the same programme tree.
- EB-4 Boragon Doll: 487/487, project.json parses in full; twin-run
  manifest sha256 `e74f0182…`.
- Scheme source of record: hatch
  `~/workspace/originals-cleanroom-programme-20261204/STATIC-KEY-DERIVATION-20261205.md`.
- Clean-room reference implementation + gates: hatch
  `~/workspace/pixel-art-re-20261220/agnietta/build/agnietta-cleanroom/`
  (`src/pgmmv.rs`: framing, unwrap, path selection, subkey derivation;
  10 tests incl. 4 adversarial refusals, run 2026-12-20).

## Guardrails

- **Preconditions:** the target tree is a PGMMV/AGTK holding whose files carry enc framing; the scheme of record in this skill is the only route attempted first.
- **Forbidden:** writing key material to any record, log, or report — only the key locator (`key_source: info.json`), the operative key length, and its sha256 may be recorded; keys are seat-held only. Trying cipher families outside the scheme of record (AES/XXTEA/RC4/EVP on the raw key) as a search. Landing plaintext from a file whose framing is refused.
- **Stop conditions:** framing invalid (padding byte outside 0..15, payload not block-aligned) — that file is refused and no plaintext is landed from it; a framing variant the scheme does not cover stops the run and is named, not improvised around.
- **Owner escalation:** a new framing variant or a title that does not open under the scheme is reported as a named gap for the Owner's programme, never forced.

## Outputs

- **Artefacts:** the decrypted tree (every enc file replaced by its verified plaintext), and the twin-run manifest.
- **Homes:** the seat/holding home named by the commissioning lane; the original enc tree is never modified in place.
- **Formats:** plaintext files in their native formats; the manifest as a sha256 listing.
- **Verification:** every output verified by magic and parse controls; the twin run's manifest is byte-identical to the first run's.
- **Failure output:** a per-file refusal naming the framing defect — no partial plaintext and no silent skip.
