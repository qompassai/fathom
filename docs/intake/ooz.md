# Intake record — ooz (Oodle decoder)

Dependency intake record for the external `ooz` binary fathom's
Oodle decode route shells. Created by the OOZ curation lane
(D3, 2026-12-15); identification evidence is in that lane's
sealed record.

## What it is

- **Upstream:** powzix/ooz — "Open source Kraken / Mermaid /
  Selkie / Leviathan / LZNA / Bitknit decompressor".
- **Source of record:** https://github.com/powzix/ooz
- **Version / commit of record:** `ooz v7.0`, commit
  `05038060aa68f9187ae9923b2388ca8db40e58d1`
  ("Hydra + Leviathan + Latest Kraken, new name ooz, better
  cmdline opts", the upstream v7.0 commit; also named in
  `crates/fathom-core/src/config.rs` at `DEFAULT_OOZ_DECODER`).
- **Licence:** GPL-3.0-or-later (the GPL-3.0+ licence header
  is carried in the upstream sources, e.g. `kraken.cpp`).
  Upstream Oodle itself is proprietary (RAD Game Tools /
  Epic); ooz is the open decompressor. Fathom never links
  ooz: it is invoked only as a bounded child process, so no
  GPL code is incorporated into fathom's binaries.
- **Role in fathom:** `decode_oodle_block`
  (`crates/fathom-native/src/iostore.rs`) frames one block
  as `[u32 LE uncompressed size][block bytes]` in a scratch
  file and runs `ooz -c <frame>`; the IoStore rung and the
  pak rung both route Oodle blocks through it. With no
  decoder configured, Oodle content is recorded
  `decoder_unavailable` — never faked.

## The binary of record

- **Install path:** `/opt/fathom/tools/ooz` (the /opt install
  of record; lanes never modify it).
- **SHA-256 pin:**
  `8951f342afe5946badb870abb0140cb17d9b30e9aa619b0dfe06468d03df9c2c`
- **Size:** 99,592 bytes. ELF 64-bit x86-64 PIE, not stripped.
- **Compiler marker:** `GCC: (GNU) 16.2.1 20260810`.
- **Banner:** `ooz v7.0` (identical to the upstream v7.0
  banner text in `kraken.cpp` at the commit of record).

### Identification evidence (2026-12-15)

- The binary's embedded banner and usage text match the
  upstream v7.0 text at the commit of record verbatim.
- A seat-local rebuild of the upstream sources at the
  commit of record (g++ 16.2.1 20260810, `-O2`, with a
  Linux compatibility shim for the Windows-oriented
  `stdafx.h`) produced a 99,560-byte binary whose symbol
  table carries the same 187 symbols as the binary of
  record (the sole difference is one compiler-generated
  switch-table label, `CSWTCH.823` vs `CSWTCH.820`).
- The rebuild's decode output is byte-identical to the
  binary of record's on all 72 upstream `testdata` files
  (12 Silesia files × Kraken / Mermaid / Selkie /
  Leviathan / LZNA / BitKnit).
- The binary of record is **not** byte-identical to the
  seat rebuild (99,592 vs 99,560 bytes): the identification
  is proven to the upstream commit, not to an exact build
  recipe. The estate build's shim/flag details are not of
  record.

## How the pin is verified

Before the install of record is refreshed, and whenever
this dependency is re-curated:

```sh
sha256sum /opt/fathom/tools/ooz
# must print:
# 8951f342afe5946badb870abb0140cb17d9b30e9aa619b0dfe06468d03df9c2c
/opt/fathom/tools/ooz 2>&1 | head -1
# must print: ooz v7.0
```

A mismatch on either check means the binary is not the
decoder of record: stop, do not decode corpus content with
it, and re-run the identification (banner, symbol census,
testdata differential against a seat rebuild of the commit
of record) before any new pin is recorded here.

## Robustness posture

Upstream's README warns ooz is **"not fuzz safe, so please
trust the input"**, and fathom feeds it untrusted corpus
bytes. The invocation discipline in `decode_oodle_block`
is therefore the safety boundary:

- Fixed argument vector (`-c`, one frame path) through
  `fathom_core::process::run` — no shell, stdin null, the
  child in its own process group.
- 30 s per-invocation timeout (`OODLE_DECODER_TIMEOUT`);
  a timeout kills the owned process group and is a
  `ProviderTimeout` error.
- Output captured under a cap equal to the declared
  uncompressed size; the payload is accepted only on exit
  code 0, no output truncation at the cap, and an exact
  length match with the declared size.
- The declared size must fit the frame's 4-byte size
  field, and a zero declared size admits only an empty
  block; both are checked before the decoder is spawned.
- The frame file is removed after every invocation.
