# Changelog — fathom

## Unreleased

- WOLF RPG Editor rung (GAP-1, Lanhua leg, 2026-12-22; branch `pax/fathom-wolf-rung-20261222`, not yet deployed): six new tools under the new `wolf` provider (games pack), full catalog 337 → 343. `census_wolf_project` (the G-30 family U tree census, landed from its branch of record), `inspect_wolf_archive` and `extract_wolf_archive` (DXA v5/v6/v8 census and extraction over the vendored unwolf 0.2.0 modules, MIT, `crates/fathom-native/src/wolf/uw/` with `NOTICE-unwolf.md`; the crypt mode is proven by parse + entry decode, and a Pro key derived from the game's key file is reported by SHA-256 only), `unprotect_wolf_data` (Pro v3.5/v1 protection removal over a copy of the target tree; the target is never written), `parse_wolf_data` (the wolfparse structural parsers from Lanhua GAP-2/GAP-3: `.dat`/`.project`/`.mps`/`Game.wolf` at 100% input consumption; key material carried by SHA-256 only), and `parse_wolf_save` (the wolfsave GAP-4 save parser: 128-byte XOR keystream decode, section map, round-trip byte-identity carried in the result). Corpus proof on 藍華絢濫 (WOLF RPG Editor Pro v3.5): 26/26 DXA archives censused and extracted, 6,657/6,657 files reconciled against the Phase 1 manifest (the 9 BasicData payloads differ by design: the manifest hashes the unprotected seat copies, and 4 carry the 62-byte anti-extraction prefix this rung preserves byte-faithfully); 409/409 data files parsed with the GAP-2 string totals reproduced exactly (769,737 strings / 2,954,708 chars / 1,846,874 CJK); the system save round-trips byte-identically (105 sections); unprotection of the protected backup tree parses 6/6 afterwards. This closes the WOLF/DXA capability gap of record since 2026-12-07.

## 0.9.15 — 2026-12-21

- Opt-deploy round: GameMaker SHDR shader carve (eab6cfc): the GameMaker census now walks the SHDR chunk of data.win — `census_gamemaker_shaders` reports the shader table (live/empty/malformed per entry) and `extract_gamemaker_shaders` (task-capable) carves each entry's DXBC blobs and STRG-referenced HLSL source texts to the export tree under the new bounds `GM_SHDR_BYTES_MAX` / `GM_SHADER_SOURCE_BYTES_MAX` / `GM_SHADER_BLOBS_MAX`, refused by name past the ceilings. Two new tools; full catalog 330 → 332, task-capable 41 → 42. Corpus-proven on the landed build: SoulQuest 53 table entries (50 live, 3 empty, 0 malformed; 100 DXBC blobs, 300 source texts), Monster_Girl_Assault 5, Doujin_Fever_Night_Assault 9 — an independent FORM/STRG/SHDR walk of the original data.win confirmed 300/300 extracted sources byte-identical and 400/400 manifest sha256 matching, and the first carved DXBC feeds `disassemble_shader_bytecode` directly (shader model 4.0, refused 0).

## 0.9.14 — 2026-12-21

- Opt-deploy round: `census_fsb5_container` auto-carves FMOD .bank (RIFF/FEV) wrappers (9de8ae9, TOOLING-GAP-250-1 rung 2): `parse_fsb5_banks` locates the FSB5 payload inside an FMOD Studio .bank wrapper by a deterministic magic scan, each candidate validated against the published header layout (version 0/1, subsound bound, declared bank size fits the remaining bytes); raw FSB5 and concatenated .resource behaviour unchanged, and a wrapper with no valid payload refuses by name. Proven on Succubus Successor v1.0.021: PlayerBaseSound.bank carves at 985,312 -> 1,150 vorbis subsounds, StageBGM.bank at 19,680 -> 18, both exhaustive with zero unknowns, matching RECORD #250 S2. No new tools; full catalog unchanged at 330.

- `expand_unity_monobehaviours` value retention gains a class filter (Delilah R1 cure): the new `value_sample_classes` argument names the classes whose decoded values are retained ("Assembly:Namespace.Class", "Namespace.Class", or a bare class name), and the retention caps apply per named class instead of across the whole run — a class past the old 4,096-sample run cap is now retained in full per class. The record carries `value_samples_filter`, per-class `value_samples_by_class` counts (decoded/retained/omitted/truncated), and `value_samples_filter_unmatched` for selectors that matched no class; unretained values are counted (`value_samples_omitted`), never silently dropped. Two caller-set bounds ride the filter, each refused by name without a filter, at zero, as a non-integer, or past its ceiling — never clamped: `value_sample_class_limit` (per-class sample cap, default 4096, ceiling 65536) and `value_sample_class_bytes_limit` (per-class byte budget, default 67108864, ceiling 268435456); the applied bounds are reported as `value_samples_class_limit` / `value_samples_class_bytes_limit`. An empty or malformed filter is refused by name. The unfiltered run is unchanged (decode-order prefix under the run-wide caps). No new tools; full catalog unchanged at 330. Verified on Delilah's real scopes: PlayMakerFSM retained 10,247/10,247 in sharedassets2 and 6,385/6,385 in level2 under caller-set bounds, against 4,592 of 17,433 retained by the unfiltered run at closure.

## 0.9.13 — 2026-12-20

- Opt-deploy round: Unity shader capability rungs (da84dcf: `resolve_unity_shaders` / `census_unity_shaders` / `extract_unity_shaders` / `disassemble_shader_bytecode`; catalog 324 → 328) plus the unity-shader fix (2d3495f: u32 platform table, name recovery, spirv-cross probe); P1 merges — `decrypt_pgmmv_resources` verb (bfb5664; composition pin 328 → 329), fathom-crypto Rijndael-256 bundle decryptor (9f2873b), Yusha Cryp/MB tools fold (ec0a289), `extract_rpgmaker_mz_data` (d299a5d; composition pin 329 → 330; task-capable pin 40 → 41, b58208d); moc3 versions 2–5 core census with the stale version-refusal test cured in the test (249b89e); pgmmv_enc Twofish `wrapping_mul` cure (0067f42, KAT-verified against libgcrypt). Full catalog 330.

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
