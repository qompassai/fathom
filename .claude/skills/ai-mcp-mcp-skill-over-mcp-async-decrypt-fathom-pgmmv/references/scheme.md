# PGMMV enc scheme — reference of record

Source: STATIC-KEY-DERIVATION-20261205 (EB-3/EB-4), confirmed against
three titles' artefacts (Agnietta, The Agnietta, Boragon Doll).

## Constants

- Fixed IV: `A047E93D230A4C62A744B1A4EE857FBA`
- Block size: 16 bytes (CBC)
- Magic: bytes 0–2 `enc`; byte 3 = final-block padding count
- Plaintext length: `file_size − 4 − byte3`

## Key unwrap

1. Read `Resources/data/info.json`, field `key` (base64).
2. Base64-decode → wrapped bytes (block-aligned).
3. Weakfish-CBC decrypt with the fixed IV → key string, NUL-padded.
4. Strip NUL padding → operative key. Record length + sha256 only.

## Resource decryption

- Operative key ≤ 8 bytes → Weakfish-CBC, fixed IV, direct.
- Operative key > 8 bytes → Twofish-CBC, fixed IV, subkey = operative
  key with the plaintext length (u32 LE) XOR-ed into its first bytes;
  any byte that becomes 0x00 is set to 0x01.

## Observed operative key lengths

| Title | Key length | Path | Files decrypted |
|---|---|---|---|
| Agnietta v1.0.5 | 8 bytes | Weakfish | 2,025 |
| The Agnietta v1.0.6 | 11 bytes | Twofish | 2,273 |
| Boragon Doll | 17 bytes | Twofish | 487 |

Key sha256 values are in each title's RECORD.md; key material itself
is seat-held only and appears in no record, skill, or manifest.

## Structural tells

- `(size − 4) % 16 == 0` for every enc file.
- Files with a shared 16-byte plaintext opening share their first
  ciphertext block (CBC, fixed IV). Plugins open with
  `(function(){\n    `, so all plugins of a title share block one.
- Identical plaintext files produce identical enc bytes (deterministic).
