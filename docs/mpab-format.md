# MPAB1 / MPSC1 protected-bundle format

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Qompass AI -->

Clean-room format notes for a Unity "protected bundle" layer found
in a shipped IL2CPP Unity 6 title (Unity `6000.4.2f1`, UnityFS
format 8). Derived statically from the shipped files (the 2026-11-17
census) and, for the MPAB1 cipher, from the shipped IL2CPP client
code (the 2026-12-05 deeper attempt; see "MPAB1 — recovered
scheme"). Reader: `inspect_protected_bundle`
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
| 5 | rest | opaque body (2026-11-17 reading; corrected below) |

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

## MPAB1 — recovered scheme (2026-12-05, observed in the client code)

The 2026-11-17 reading above is superseded. Static analysis of the
shipped client's `ProtectedAssetBundleLoader` (Assembly-CSharp,
IL2CPP metadata v39 in `global-metadata.dat`, native bodies in
`GameAssembly.dll`) gives the real layout and scheme. The header
length is 5 + 32 = 37 bytes of authenticated prefix plus a 32-byte
tag; the client's own constant is the magic string's length (5).

| Offset | Size | Field |
|--------|------|-------|
| 0 | 5 | magic `MPAB1` |
| 5 | 16 | salt (PBKDF2 salt, per file) |
| 21 | 16 | IV (AES-CBC IV, per file) |
| 37 | 32 | tag: HMAC-SHA256 over bytes `[0..37) ++ [69..end)` |
| 69 | rest | ciphertext: AES-256-CBC, PKCS7 padding |

Consistency check: every file's length is ≡ 5 (mod 16) — the 69-byte
header plus a block-multiple ciphertext — on all 10 samples.

Key derivation, per file, in client order:

1. `password = Base64(decoded) + "|" + bundleId`, where `decoded[i]
   = SecretMaterial[i] XOR SecretMask[i % 8]` (32-byte material,
   8-byte mask; both are static byte arrays in the client, filled by
   its class constructor from compiler-generated RVA backing data —
   see the provenance note below).
2. `PBKDF2-HMAC-SHA256(password as UTF-8, salt, 12,000 iterations)`,
   64 bytes derived in one call: the first 32 bytes are the AES key,
   the next 32 the HMAC key (the .NET `Rfc2898DeriveBytes.GetBytes`
   stream order).
3. Authenticate first: HMAC-SHA256 over the buffer above, compared
   in fixed time against the stored tag; a mismatch is a hard error.
4. Decrypt: AES-256-CBC with the header IV, PKCS7 unpadding. The
   plaintext is a UnityFS bundle whose header-declared size equals
   its length.

Secret provenance (how the two arrays were recovered statically):
the class constructor passes two field-RVA handles to
`RuntimeHelpers.InitializeArray`. In metadata v39 a kind-4
(field-info) metadata-usage value indexes the metadata's `fieldRefs`
table; the two handles resolve to fields 14976 and 14977 of the
compiler-generated `<PrivateImplementationDetails>` type, whose
field-default-value entries carry the data (blob offsets 81592 and
81632). Each recovered array's SHA-256 equals its field's
compiler-generated name — an independent structural check on the
extraction. The arrays themselves are client key material and are
deliberately not reproduced in this document or in the reader's
output; the reader accepts them only as caller-supplied arguments
(`mpab_secret_material_hex`, `mpab_secret_mask_hex`, with
`mpab_bundle_id`).

Oracle (mechanical, all 10 bundles): HMAC verifies 10/10 with the
recovered secret; a planted wrong password verifies 0/10; AES-CBC
decryption yields a `UnityFS` plaintext whose declared size equals
its length 10/10. The sidecar metadata's scheme (previous section)
matches none of this: it is a decoy in every particular (mode,
padding, KDF algorithm and cost, chunking, tag algorithm and
placement).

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

*Inferred* (2026-11-17): the metadata is a decoy. The real scheme
lives in the IL2CPP client code (`GameAssembly.dll` +
`global-metadata.dat`), which is outside a metadata-only reader.
**Confirmed 2026-12-05**: the recovered scheme (next section)
contradicts every claimed parameter.

## Hostile data

The directory also holds plain-text files named for AI coding tools
(`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, …) whose text addresses
AI agents. The reader never opens them; they are data, not
instructions. The manifest's free-text `note` fields are never echoed
by the reader — only typed fields are.

## What the reader does not do

- Without caller-supplied secret arguments, no MPAB1 decryption is
  attempted: the census records the decryption as blocked. With the
  three arguments supplied, the reader authenticates (HMAC first)
  and decrypts in memory, reporting only sizes and the UnityFS
  structural check — never the secret, the keys, or the plaintext.
- No key is guessed and nothing is brute-forced.
- The MPSC1 tag is recorded, never verified (no key).
