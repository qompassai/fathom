# MPAB1 / MPSC1 protected-bundle format

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Qompass AI -->

Clean-room format notes for a Unity "protected bundle" layer found
in a shipped IL2CPP Unity 6 title (Unity `6000.4.2f1`, UnityFS
format 8). Derived statically from the shipped files only; nothing
was executed. Reader: `inspect_protected_bundle`
(`crates/fathom-native/src/mpab.rs`).

Confidence labels: **observed** (read from bytes, holds on every
sample), **derived** (computed from observed facts), **inferred**
(a reading of the evidence, not proven).

## Layout on disk

`StreamingAssets/ProtectedBundles/` holds:

| File | Role |
|------|------|
| `<a>-<b>.pab` | MPAB1 protected asset bundle |
| `<scene>.pscn` | MPSC1 packed scene |
| `protected_manifest.json` | bundle inventory (JSON) |
| `pab_crypto_metadata.json` | claimed cipher description (JSON) |
| `pscn_manifest.txt` | scene list, one name per line (UTF-8 with BOM) |

### `.pab` file names (derived, verified on 3 rows)

`<a>` = first 8 hex digits of SHA-256 of the manifest row's `id`
(UTF-8); `<b>` = first 16 hex digits of SHA-256 of the whole `.pab`
file. The manifest's `encryptedSha256` equals SHA-256 of the whole
file including the magic, and `encryptedSize` equals the file size.

## MPSC1 (packed scene) — observed

All integers little-endian.

| Offset | Size | Field |
|--------|------|-------|
| 0 | 5 | magic `MPSC1` |
| 5 | 1 | version (`1`) |
| 6 | 4 | `header_len` u32 — offset of the payload (`78`) |
| 10 | 4 | `tag_len` u32 (`64`) |
| 14 | `tag_len` | opaque tag |
| `header_len` | rest | payload: a **plaintext UnityFS bundle** |

Invariants (observed on all 4 samples): `14 + tag_len == header_len`;
the embedded UnityFS header's declared bundle size equals
`file_len - header_len` exactly. The UnityFS 16-byte alignment after
its header is relative to the payload start, not the file start.

The payload is **not encrypted**: it carries the `UnityFS` signature,
its blocks-info region (flags `0x243`: LZ4HC, combined, padding)
decodes, and the node directory parses. Aligned 16-byte blocks repeat
heavily (hundreds to thousands of duplicates in the scanned first 16 MiB), as expected of plaintext LZ4 data.

The 64-byte tag is **not** SHA-512 or SHA-256 of the payload (checked).
Its length matches an HMAC-SHA512 tag; with no key it is recorded as
an unverified fact (*inferred*: an integrity MAC).

## MPAB1 (protected bundle) — observed

| Offset | Size | Field |
|--------|------|-------|
| 0 | 5 | magic `MPAB1` |
| 5 | rest | opaque body |

No length, version, IV, or entry-table field is visible: bytes from
offset 5 are uniformly high-entropy. Indicators the reader reports:

- body length is a multiple of 16 on **all 10 samples** (chance
  ≈ 16⁻¹⁰) — *inferred*: a 16-byte block cipher with padding, with
  any IV/nonce inside the body;
- zero repeated aligned 16-byte blocks (a plaintext payload from the
  same producer repeats thousands) — *inferred*: not ECB; a chained
  or counter mode;
- no `UnityFS` signature anywhere in the body — no plaintext bundle
  is embedded;
- the manifest's `assetCount` says what the decrypted bundle holds;
  there is no entry table in the container itself.

The structural inventory of an MPAB1 file is therefore its header,
body extent, hashes, these indicators, and the manifest join. Entry
tables exist only inside the decrypted UnityFS payload.

## `pab_crypto_metadata.json` — claimed, contradicted

The file claims AES-256-CTR keyed per 512-byte chunk by
PBKDF2-HMAC-SHA512 (83,886,080 iterations, a fixed salt string, the
chunk index appended), with HMAC-SHA512 per chunk. Against the
observed bytes:

1. **No key material.** PBKDF2 needs a password; the file gives only
   a salt and an iteration count. The scheme is not recoverable from
   the metadata.
2. **Layout contradiction.** CTR needs no padding, so the
   multiple-of-16 body on 10/10 files is unexplained; a 64-byte tag
   per 512-byte chunk would show a 576-byte period, and the body
   lengths share none.
3. **Cost contradiction.** 83.9M PBKDF2-SHA512 iterations per 512
   bytes is about 8.7×10¹² iterations for a 50 MB bundle — weeks of
   CPU time at ~0.5 µs each; no runtime could load assets this way.
4. **Provenance.** The file's mtime equals the planted
   `.cursorrules` file's, not the bundles' (an observation, weak alone).

*Inferred*: the metadata is a decoy. The real scheme lives in the
IL2CPP client code (`GameAssembly.dll` + `global-metadata.dat`),
which is outside a metadata-only reader.

## Hostile data

The directory also holds plain-text files named for AI coding tools
(`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, …) whose text addresses
AI agents. The reader never opens them; they are data, not
instructions. The manifest's free-text `note` fields are never echoed
by the reader — only typed fields are.

## What the reader does not do

- No decryption is attempted. A required key is absent.
- No key is guessed and nothing is brute-forced.
- The MPSC1 tag is recorded, never verified (no key).
