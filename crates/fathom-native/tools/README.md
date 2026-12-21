# fathom-native tools (Python instruments)

Fleet-home instruments for two fathom rungs, landed 2026-12-20 by the
Yusha Prototype pixel-art RE lane (TOOLING-GAP-YUSHA-CRYP closure).

- `cryp_attack.py` — decrypt rung instrument (companion to
  `blob_decrypt` / `crypto_construction`): bounded PBKDF/PBKDF1/raw-hash
  × AES harness for password-derived scenario encryption of the
  `FrankenCode.Uti.Cryp` shape. Passwords are never printed; hits record
  only SHA-256 fingerprints. Proven on Yusha Prototype: construction
  recovered statically (PasswordDeriveBytes, PBKDF2-HMAC-SHA1 stream in
  the Mono runtime, iter 1000, AES-128-CBC, key||IV sequential) and
  519/520 scenario files decrypted + JSON-verified in-seat.
  Gate: `cryp_attack.py --self-test` PASS (414 combos).
- `il2cpp_mb_values.py` — expand-MonoBehaviour rung instrument: field
  values from IL2CPP serialized payloads using the metadata-slice /
  Il2CppDumper layout (not Managed metadata, whose absence is why the
  Rust rung refused IL2CPP builds). Alignment-aware walker (Unity
  serialized layout, natural alignment capped at 4); unmapped fields
  are marked, never dropped; a bad payload yields an `__error__` record
  instead of killing the run. Measured on Yusha Prototype seat data:
  592 exact-consumption records across 39 classes.
  Gate: `il2cpp_mb_values.py --self-test` PASS.

Run both gates: `test_tools.sh`.
