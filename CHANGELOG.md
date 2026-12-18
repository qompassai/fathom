# Changelog — fathom

## Unreleased

- Memory-scan family + seat-session spine (CE programme lane L1, 2026-12-18): four observe-class tools in the `process` provider — `scan_new` / `scan_next` / `scan_results` / `scan_aob` — over seat-session handles (`fathom_core::seat`; `fathom seat issue` CLI verb). Sessions persist as deterministic artefacts (`fathom-scan-session/1`) under the state dir. Full catalog 297 → 301; version 0.2.0 → 0.3.0.


- Fleet shape cure (2026-12-11): agent-card invocation now names the installed binary of record, `/opt/fathom/bin/fathom`, replacing the mirror build path. No code or tool-surface change.


<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Qompass AI -->

## 1.0.0 — 2026-10-29

- One 1.0.0 version line across the workspace, every crate, and
  server.json (`ai.qompass/fathom`).
- Crate rename (D-297): `fathom-mcp` -> `fathom-mcp-server`. The
  registry identity `ai.qompass/fathom` is unchanged.
- Ghidra parity ladder complete through G3: read core (G1),
  transactional documentation/write path (G2), cross-binary
  documentation transfer (G3); tools/list = 158 tools.
- Deferred visibly at 1.0.0 (see COMPLIANCE.md): the witness
  bundle, web-RE, and YouTube-RE Y3-Y5; BEAM opcode decode and
  the NativeAOT NativeFormat graph remain NOT-IMPLEMENTED
  honest partials.

## 0.1.1 — 2026-10-18

- Registry publication of `ai.qompass/fathom` 0.1.1 (MCPB
  bundle) — the last published registry version before 1.0.0.

## 0.1.0 — 2026-10

- The initial landed line (October 2026): the REA adaptation
  stages S1-S8 (readers, Python/PyInstaller, BEAM inventory,
  GPU code objects, NativeAOT screen), the rmcp modern-era
  standardization, fathom-video (YouTube-RE Y1-Y2), and the
  Ghidra parity ladder G1-G3 all shipped on this version line
  before the 1.0.0 coherence bump.
