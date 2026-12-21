# Changelog — fathom

## Unreleased

## 0.9.12 — 2026-12-20

- Opt-deploy round: G-23 protected-metadata dispatch-note cure (793d3da), G-24 Godot audio sentinel tests (83bc20a), G-36 HM-T3/HM-T4 cures (19c4c1f, f3e0fcc), the 0.9.11 version-bump + agent-card lineage landed on main (bf79c88, 5a9595d), and the cue_id normalization cure (36ad153: `cue_id` now hashes the path-free payload, so twin-run eval grading compares stable across sandboxes). No tool-surface change; full catalog unchanged at 324.

- Mono instances/enum cure (defects D1/D2, 2026-12-18): `mono_instances` on IL2CPP now drives the runtime's liveness calculation from a collector-censused static-root set (every image, corlib included, value-type statics walked for the references they hold) plus the runtime's own from-statics calculation — the from-statics-only search returned 0 for every class on a real player whose game classes had not yet run their class initializers, because that calculation skips corlib classes by design and every other class's statics were still zero (mechanism renamed `liveness_from_statics` -> `liveness_static_roots`). `mono_enum` fields/methods no longer hard-fail on the first unresolvable flat class name ("class 'StackElem' is not loaded"): the census carries the class handles themselves, and any class whose own enumeration fails is skipped and reported by name in the reply's new `skipped` field, never silently dropped. No tool-surface change; full catalog unchanged at 318; version 0.9.3 -> 0.9.4.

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
