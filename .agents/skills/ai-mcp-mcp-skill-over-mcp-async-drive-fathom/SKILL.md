---
name: ai-mcp-mcp-skill-over-mcp-async-drive-fathom
description: >-
  Drive fathom, the estate's reverse-engineering MCP server, from
  its /opt install: profile-based tool surfaces (core 17 tools by
  default; apple/art/games/ghidra/js/managed/media/observe/web
  packs; full = 352 tools), the folded-in model-intake gates
  (scan_gguf_artifact, scan_model_artifact), and the handshake
  discipline for its modern-era-only rmcp face. Use when a lane
  needs fathom's census, extraction, disassembly, or intake-scan
  tools, or needs to know which profile a surface lives in.
  Trigger keywords: fathom, fathom serve, --profile,
  scan_gguf_artifact, scan_model_artifact, tools/list census.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: qompassai
  content_label: sfw
---

# Fathom — the RE MCP server (install of record)

## Install of record (/opt) — 2026-12-10

- Binary: `/opt/fathom/bin/fathom` (sha256 `e7a398a0…`),
  version 0.2.0 (server.json pair: Fathom /
  [fold-back note 2026-12-19: this is the 2026-12-10 install
  record, NOT the current pin — the live binary is fathom
  0.9.10, sha256 `71b80772…`, 322 tools full profile, per the
  2026-12-19 FR-01 + FR-05 deployment refresh section below;
  verified firsthand against /opt at that deployment. The
  0.9.9 pin (`cf42b1cb…`) it supersedes is kept as
  `/opt/fathom/bin/fathom.bak-20261219-pre-fr01-fr05-0.9.9`.
  Pin cure 2026-12-25: superseded again — the live binary
  is fathom 0.13.0, sha256 `d0034580…`, 352 tools full
  profile, per the 2026-12-25 pin-cure section at the end
  of this file; re-probed firsthand against /opt for that
  cure.]
  ai.qompass/fathom), built from main `4d03fbaa`
  (the serve-verdict composition landing, refreshed
  2026-12-10; prior install was main `fe3712b`,
  sha `9207c953…`, the corpus-screen intake fold
  landing of the same day). The MANIFEST §7.2 install
  record (main `d2205af`, 8 core tools, sha `5aa9918a…`)
  is superseded by these landings — do not cite it.
- Companion: `/opt/fathom/tools/fathom-tui` (sha256 `f5c1c2fc…`).
- Config: none shipped. The server reads an operator-local
  fathom.toml; `/opt/fathom/config/` stands empty by design.
- Card: `/opt/fathom/specs/agent-card.json` (sha256
  `c6180e3a…`; regenerated from the installed binary,
  2026-12-10: 272 total tools full profile / 15 default;
  joins the server.json pair; carries the per-profile
  skill census).

## Surface history — the dated strata (2026-12-08 → 2026-12-19)

The dated surface strata that stood here — each a full surface statement in its day, each superseded by the next — live in `references/surface-history.md`, moved there 2026-12-24 to keep this file under the spec's 500-line guide. Load it when a historical count, a superseded figure, or the landing record of a surface is the question; the current surface is stated by the sections from Known limits onward, below. The strata, in order:

- Surface — verified 2026-12-08 from the /opt binary
- Surface — refreshed 2026-12-10 (supersedes the counts above)
- Surface — refreshed 2026-12-16 (supersedes the counts above)
- Surface — refreshed 2026-12-18 (supersedes the counts above)
- Surface — refreshed 2026-12-18, L2 (supersedes the counts above)
- Surface — refreshed 2026-12-18, L4 (supersedes the counts above)
- Surface — refreshed 2026-12-18, L3 (supersedes the counts above)
- Surface — refreshed 2026-12-18, L5 (supersedes the counts above)
- Surface — refreshed 2026-12-18, L6 (supersedes the counts above)
- Sprite-class surface — landed 2026-12-18, fathom 0.9.0 (recorded 2026-12-19)
- Surface — refreshed 2026-12-18, Zen-schema recovery (supersedes the counts above)
- Surface — refreshed 2026-12-19, Zen walker native-struct cure (supersedes the counts above)

Tools and names the strata use that this body does not otherwise repeat: `build_reconstruction_obligation_ledger`, `census_combined_app`, `class_unresolved`, `compare_artifacts`, `decode_refusal`, `delete_reconstruction_proof`, `dissect_compare`, `dissect_structure`, `export_evidence_bundle`, `extract_unreal_cooked_values`, `intake_cue_translation`, `intake_declare`, `intake_preflight`, `intake_screen`, `intake_verify_declaration`, `mono_attach`, `mono_enum`, `mono_instances`, `mono_resolve`, `parse_sprite`, `patch_apply`, `patch_check`, `pointer_rescan`, `pointer_scan`, `pointermap_snapshot`, `recover_zen_schema`, `scan_aob`, `scan_gguf_artifact`, `scan_model_artifact`, `scan_new`, `scan_next`, `scan_results`, `scan_serve_verdict`, `schema_mismatch`, `serialize_usmap`, `session_info`, `session_table`, `spec_record`, `unreal_pe_schema`, `verify_evidence_bundle`, `verify_reconstruction_proof`, `watch_clear`, `watch_hits`, `watch_set`.

## Handshake discipline

Modern era only. Open with initialize at protocolVersion
`2026-07-28` carrying the `_meta` protocol fields; the
server answers with the era-guard error object whose
data names the requested version as supported — the
session then proceeds, and every later request must
also carry `_meta` or it is refused. Re-probe the
installed binary before citing any count; a count from
memory is not evidence.

## Known limits — recorded from title records (2026-12-19 fold-back)

- `census_addressables` refuses Addressables catalogs whose key data
  uses non-string (tag-1) keys: `artifact_integrity_mismatch`
  ("JSON catalog key 403 has type tag 1; the recovered layout covers
  string keys (tag 0) only"). First recorded on Heroin Battle Arena
  (Unity 2022.3.52f1 IL2CPP, catalog census recovered by independent
  parse: 810 IDs). Cure commissioned: Lane D Brief 1
  (retroactive-foldback-20261219).
- `UNITY_EXTRACT_BYTES_MAX` is a **cumulative per-call budget**,
  not a per-file cap (FR-01/FR-18 settlement, source-settled
  2026-12-19; full settlement hatch
  `~/workspace/fleet-refinement-20261219/FR-01.md` §4, correction
  filed in `MAJI-CLOSURE.md` §1.6). The constant exists in
  `crates/fathom-core/src/limits.rs`:
  `UNITY_EXTRACT_BYTES_MAX = 4_294_967_296` (4 GiB). One
  `ExtractState` serves one `extract_unity_payloads` invocation,
  shared across all sources of that call; `write_budgeted`
  (`crates/fathom-native/src/unity.rs`) refuses a write that
  would push the call's written total past the bound, and that
  entry lands as `skipped_budget`. The arm classes write under
  a separate 16 GiB budget, `UNITY_ARM_EXTRACT_BYTES_MAX`
  (17,179,869,184), for the native-class documents. Consequences:
  (i) do not claim a file was budget-blocked without a
  `skipped_budget` record naming it — in the Maji_Iki instance
  no `skipped_budget` record named the 20 textures in question,
  and they decoded 20/20 (population 394/394) once the payloads
  rung was simply run over `resources.assets`; (ii) inlined
  constants do not survive into the installed binary's strings,
  so a binary strings check cannot rule a symbol out —
  `strings` on the installed 0.9.9 binary contains no
  `UNITY_EXTRACT_BYTES_MAX` string (Rust inlines the constant),
  and that absence proved nothing about the budget's existence.
  The wrong claim "4 GiB budget blocked 20 textures" stood in
  the Maji_Iki closure record until it was settled against the
  fathom source; neither bound was approached by those runs
  (`skipped_budget` 0 in both proof runs).
- `decode_unity_textures` stops mid-run when its global output
  budget is exhausted (`decode output budget exhausted`), keeping
  the partial output with no per-file accounting of where it
  stopped. First recorded on Magic Coin (2,878 files written;
  the media census over the same files was complete, so the census
  layer — not pixel decode — is the load-bearing surface when this
  fires). A budget parameter or a decoded-prefix manifest would
  close it; recorded as a note, not a commission (proportionality,
  per the title record).

## Adjacent skills

`ai-mcp-mcp-skill-over-mcp-async-run-fathom-dynamic-census` (the gdb dynamic-census lane)
and `ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games` (game extraction) are
procedure skills that run on top of this surface; this
skill is the install/surface record they share. Managed
(Mono) code recovery is not a fathom surface — it is
the `ilspycmd` route recorded in
`ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games`.

## Surface — refreshed 2026-12-19, converter surfaces landing (supersedes the counts above)

Re-probed firsthand from the /opt binary after the
converter-surfaces landing (main `048a806`, source stamp
`b6b60ad`): binary sha256 `287b1347…`, server version
**0.9.6** (0.9.5 → 0.9.6 for this landing). **Full
profile: 318 tools** (unchanged count — no new tools;
the census pin in fathom-cli composition.rs holds at
318, re-measured by its test at this landing). The
converter (`convert_unreal_cooked_spec`) gains cure
(b)'s header-class schema decode for all schema legs
plus per-surface `fathom-cooked-evidence/1` evidence
documents and a manifest `surfaces` census, and the
landing cures for the converter-layer debt cure (a)
exposed: the binding walk reads the schema decode's
emitted names (`ObjectBindings` / `BindingName` /
`ObjectGuid`; `CameraBindingID` resolves through its
nested `Guid`), a MovieScene with no TickResolution of
its own falls back to its channels' native rate (only
when every channel carrying one agrees, counted as
`tick_resolution_from_channels`), open section-range
bounds fold to the clip range, and 3D-transform
sections resolve their nine channels from the repeated
same-name rows the decode emits. On ikisaw with the
recovered schema (sha `b2a48142…`): sequences written
0 → **159** of 243 MovieScene exports (channels 2,005,
keys 29,423; 15 empty; the rest refused by name —
duplicate key frames across sections, 1 negative
playback start by design, 1 with no rate from any
source); per-surface evidence — mesh 416/438 (22
SkeletalMesh refused on PerPlatformFloat), texture
1,171/1,171, audio 628/628, anim 494/514 (20 refused:
PerPlatformFrameRate / AnimationAttributeIdentifier),
morph 3,915/3,915, blueprint Function 5,151/5,151
byte-level (script-end marker 5,151/5,151); estate-
converted 0 per surface by design (no torogao mesh /
image / audio format of record — the format ruling is
the Owner's). The schema-less baseline reproduces
exactly (42 curves / 130 keys, same 4 refusals) and
the wrong-schema (eriksholm) adversarial stays
fail-closed by name.

## Surface — refreshed 2026-12-19, .je XOR bundle landing (supersedes the counts above)

Re-probed firsthand from the /opt binary after the
.je-XOR landing (main `acf6daa`, source stamp
`b946517`): binary sha256 `7b9cef4d…`, server version
**0.9.7** (0.9.6 → 0.9.7 for this landing). **Full
profile: 319 tools** (+1 — the census pin in
fathom-cli composition.rs holds at 319, re-measured
by its test at this landing). The new tool is
`decrypt_xor_unityfs_set` (fathom-native): a
repeating-XOR UnityFS bundle rung for the `.je`
carrier class — known-plaintext key recovery from
the bundles alone, with the never-`env.container`
rule encoded. Gate of record: 7,608/7,608 bundles
across both Hypnosis Master holdings, hash-identical
to the extraction lane's Leg A output. Landing:
branch `pax/fathom-je-xor-20261219` fast-forwarded
to main (`b946517`), agent cards regenerated and
committed (`93f65ff`, gunsmith verify AGREE at 319 /
0.9.7), a two-lint clippy cure on the new file
(`acf6daa`, behaviour unchanged, crate tests green),
workspace gates on the merged tree 2,198 passed /
0 failed; pushed to origin/main and read back at
`acf6daa` (Owner word 2026-12-19 08:11 PT).

## Surface — refreshed 2026-12-19, animator/metadata census landing (supersedes the counts above)

Re-probed firsthand from the /opt binary after the
animator/metadata landing (main `48a6604`, source
stamp `c3511ff`): binary sha256 `14ec3e95…`, server
version **0.9.8** (0.9.7 → 0.9.8 for this landing).
**Full profile: 321 tools** (+2 — the census pin in
fathom-cli composition.rs holds at 321, re-measured
by its test at this landing). The new tools are
`census_animator_states` (fathom-native:
AnimatorController state-grain census — layers, state
machines, states with clip bindings resolved through
blend trees, transitions with conditions, parameters;
plus AnimatorOverrideController clip pairs) and
`census_il2cpp_metadata` (fathom-native: single-file
`global-metadata.dat` census — header/section census
for metadata versions 29–31 with consistency
cross-checks; transformed or unproven-version files
refused by name). Gate of record: the Hypnosis
Master fixture — controllers 104/104, overrides
12/12, clips 472/472 resolved, twin runs
byte-identical (document sha256 `e2615cdc…`); the
metadata census matched the extraction driver's
independent counts exactly (string pool 89,689,
type definitions 12,261). Landing: branch
`pax/fathom-animator-metadata-20261219` merged to
main (`327e413`), agent cards regenerated and
committed (`48a6604`, gunsmith verify AGREE at 321 /
0.9.8; /opt specs card regenerated, sha256
`c191fc7b…`), workspace gates on the merged tree
2,204 passed / 0 failed; /opt reinstalled from the
merged main (the branch-built binary it replaced is
kept as `fathom.bak-20261219-pre-animator-landing-0.9.8`)
and the reinstalled binary's census output verified
byte-identical to the branch build's gate document
(`e2615cdc…`); pushed to origin/main and read back
at `48a6604` (Owner word 2026-12-19 08:46 PT).

## Surface — Hypnosis Master fold-back consolidation, 2026-12-19 (pin of record)

This section consolidates the three Hypnosis Master
rungs into the single current pin; it supersedes the
0.9.7 / 319 pin in the `.je` section above as the
current state (that section stands as its dated
landing record). Server **0.9.8**, full profile
**321 tools** (318 → 319 → 321), /opt reinstalled
from main `48a6604` and verified byte-identical
against the branch build's census gate document.
The three rungs, all YIELDED and LANDED to main:

1. `decrypt_xor_unityfs_set` (0.9.7, main `acf6daa`)
   — repeating-XOR UnityFS `.je` bundle-set decryption
   with known-plaintext key recovery, deterministic
   `xor-decryption-manifest.json` (period + recovered-key
   SHA-256 only, never key material), plain bundles
   passed through byte-identical, unrecoverable files
   refused by name; the never-`env.container` family
   rule is encoded in the tool (no container code path).
   Gate: 7,608/7,608 `.je` across both holdings,
   0 refused, period 17, 3,804/3,804 hash agreement
   with the independent driver pass.
2. `census_il2cpp_metadata` (HM-T1, 0.9.8, main
   `48a6604`) — single-file `global-metadata.dat`
   census: header/version, section table with sizes,
   string-pool count, image/assembly counts, file
   hash; transformed or unproven-version files refused
   by name. Gate: Hypnosis Master metadata matched the
   driver's independent counts exactly (string pool
   89,689; type definitions 12,261).
3. `census_animator_states` (HM-T2, 0.9.8, main
   `48a6604`) — AnimatorController state-grain census:
   layers, state machines, states with clip bindings
   resolved through blend trees, transitions with
   conditions, parameters, plus AnimatorOverrideController
   clip pairs. Gate: controllers 104/104, overrides
   12/12, clips 472/472 resolved, twin runs
   byte-identical. **Known limit:** controllers in
   typetree-stripped serialized files are refused by
   name (Hypnosis Master: MessageBox, SplashScreen,
   START) — the cure is an external typetree source
   for stripped files, filed as a scoped brief in the
   Hypnosis Master consolidation manifest, not yet built.

Catalogue pin for the `fleet_mcp_fathom` row settles
at **321** in the same act.

## Surface — refreshed 2026-12-19, FSB5 decode landing (supersedes the counts above)

Re-probed firsthand from the /opt binary after the
FSB5 decode landing (main `adae675`, source stamp
`931b7a4`): binary sha256 `cf42b1cb…`, server
version **0.9.9** (0.9.8 → 0.9.9 for this landing).
**Full profile: 322 tools** (+1 — the census pin in
fathom-cli composition.rs holds at 322, re-measured
by its test at this landing). The new tool is
`decode_fsb5` (fathom-native, the Maji_Iki T2 rung:
FSB5 bank decode — PCM-family streams (codecs 1–5)
rewrapped to WAV verbatim; codec-15 Vorbis streams
reconstructed into standard Ogg Vorbis and decoded
to 16-bit PCM WAV through lewton (T2-D2), the
bank-declared sample count enforced exactly). The
Vorbis setup packets come from a pinned data asset
(T2-D1): `crates/fathom-native/assets/fsb5_vorbis_setup_headers.bin`
(161 entries, sha256 `32aeaa6b…`; provenance file
beside it — community table lineage python-fsb5 /
Fmod5Sharp / vgmstream, derived estate-side from
the estate-provisioned vgmstream-cli r2168 binary
and validated by a bit-exact in-module setup
parser). A setup id the table does not carry is
refused by name (`setup_unknown:<crc>`), never
force-fit. Gates: 12/12 banked Maji_Iki smoke banks
decode end-to-end, sample counts exact, PCM within
1 LSB of the banked vgmstream/libvorbis oracle
WAVs, twin runs byte-identical; corpus coverage
census 81/81 distinct setup ids over 25,072 held
codec-15 subsounds; workspace suite 2,210 passed /
0 failed; theodolite verified-zero on the touched
files (planted-error control reported). Landing:
branch `pax/fathom-fsb5-decode-20261219` merged to
main (`f54526a`), agent cards regenerated and
committed (`adae675`, gunsmith verify AGREE at 322 /
0.9.9; /opt specs card regenerated, sha256
`2ca47c56…`); /opt reinstalled from the merged main
(the 0.9.8 binary it replaced is kept as
`fathom.bak-20261219-pre-fsb5-0.9.8`) and the
reinstalled binary's decode of smoke bank
fsb5_04 verified byte-identical to the branch
build's gate output; pushed to origin/main and
read back at `adae675` (Owner word 2026-12-19
09:46 PT).

## Surface — refreshed 2026-12-19, FR-01 + FR-05 deployment (supersedes the version above; counts unchanged)

Deployed from origin/main `09b9c1a` (FR-01 merge:
MeshRenderer/MeshFilter/Material payload documents,
`e7f15a7`; FR-05 merge `375affa`: shared TaskStore so
task handles survive re-discover on the HTTP service)
under Owner commission 2026-12-19 16:24 PT. Server
version **0.9.10** (0.9.9 → 0.9.10, the repo's
patch-per-landing convention; version commit `7dc9185`,
cards commit `c981396` — both on the primo mirror's
local branch `pax/fathom-opt-deploy-20261219`, not
pushed under this commission). Binary sha256
`71b80772…`, built brokered on primo (release,
fathom-cli). Gunsmith verify AGREE at 322; /opt specs
card regenerated from the deployed source (stamp
`7dc9185`, sha256 `a0f55f41…`, byte-identical to the
committed repo card). Surface unchanged: tools/list
re-probed from the installed binary — **322 tools,
names byte-identical to the 0.9.9 baseline capture**.
Functional probes against the installed binary: FR-01
extraction over the Maji_Iki 0.551 targets emits
MeshRenderer 1854 / MeshFilter 1275 / Material 30
documents (the FR-01 record's counts exactly); FR-05
HTTP repro (the FR-05 lane's own harness) collects
4/4 scenarios (baseline 0.9.9: 0/4). Rollback artefact:
`/opt/fathom/bin/fathom.bak-20261219-pre-fr01-fr05-0.9.9`.
Record: hatch `~/workspace/fathom-opt-deploy-20261219/RECORD.md`.

## Surface — refreshed 2026-12-25, 0.13.0 pin cure (supersedes the counts above)

Re-probed firsthand from the /opt binary for this pin
cure (commissioned after the OriginKit RE run found the
0.9.10 / 322 pin stale against primo): binary sha256
`d0034580…` (full:
`d0034580505e07848ef47024772fe62a7d03c30ad6f96023bcf334357ab35b4c`),
server version **0.13.0**, source revision
`2ae0cde9579c44b1f4069a64a53377e48a13d058`
(`session_info`), full-profile catalog digest
`13d2935b…`. **Full profile: 352 tools** (322 → 352
since the 0.9.10 pin). Counts measured per explicit
`--profile` via `session_info`: core 17, apple 19,
art 22, games 159, ghidra 141, js 24, managed 20,
media 28, observe 52, web 23, full 352. Against the
0.9.10 pin's per-profile figures (figure/BUILD.md):
games 128 → 159, managed 18 → 20, observe 49 → 52;
core, apple, art, ghidra, js, media, web unchanged.
The core profile still serves the same 17 intake /
session / evidence tools named throughout this record.
The /opt specs card of record was regenerated
2026-12-25 (`/opt/fathom/specs/agent-card.json`,
sha256 `196f128e…`, version 0.13.0). The immediate
predecessor build is kept as
`/opt/fathom/bin/fathom.bak-20261225-pre-2ae0cde`.

**Bare-serve correction (supersedes the 2026-12-16
caveat in the strata):** the operator XDG config no
longer pins `tool_profile = "full"` — that pin was
REMOVED 2026-12-23 by Owner ruling (full-by-default
launch is too much token spend; the config's own
comment records the removal). A bare `fathom serve`
now falls through to the compiled default, **core**
(probed firsthand for this cure: a bare `session_info`
answers core, 17 tools, catalog digest `023f6627…`).
The full surface is requested explicitly by the
consumers that need it (Codex launch args; Diver
`--profile full`). The discipline is unchanged and
now cuts the other way: a profile's count is only a
claim when `--profile` is named explicitly, because
bare-serve behaviour is config-dependent and has
changed once already.

**Tool-name verification:** every tool name this
body's operative sections rely on was checked against
the live 352 and is present — `scan_gguf_artifact`,
`scan_model_artifact`, `census_addressables`,
`extract_unity_payloads`, `decode_unity_textures`,
`convert_unreal_cooked_spec`,
`decrypt_xor_unityfs_set`, `census_animator_states`,
`census_il2cpp_metadata`, `decode_fsb5`,
`session_info`. Three names in the strata index above
are no longer served at 0.13.0: `parse_sprite`,
`serialize_usmap`, `unreal_pe_schema` — no successor
names are evident in the live list; the strata that
record their landings stand as dated records.
(`class_unresolved`, `decode_refusal`,
`schema_mismatch` in the same index are
refusal/outcome codes, never tools.) Record: hatch
`~/workspace/gap-commissions-20261225/fathom-pin-cure.md`.

## Guardrails

- Preconditions: the install of record is the live /opt/fathom pair, cited by its live probe (server/discover + tools/list) — never the superseded install strata in this file's surface history; the profile the task needs is named before the surface is read.
- Forbidden: citing a superseded pin, version, or tool count from this file's dated strata as the current surface; claiming a profile distinction the live tools/list does not show; running intake scans (scan_gguf_artifact, scan_model_artifact) as a substitute for the model gate of record.
- Stop conditions: the live probe disagrees with the pin the task was planned against — stop, name the disagreement, and re-derive the surface from the live server before any count is quoted.
- Owner-escalation acts: installing, upgrading, or re-pinning fathom in /opt stays an Owner / programme act.

## Outputs

- Artefacts: the fathom surface facts: the live version and pin, the per-profile tool counts (default core vs packs vs full) from the live tools/list, and the handshake outcome for the modern-era rmcp face.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the server's own discover / tools/list result shapes, with counts taken from the live response, never from this file.
- Verification: every count quoted is re-derived from a live tools/list in the same session; the census of record (Wave 0) is the cross-check, and a disagreement is named, not averaged.
- Failure output: the tool's refusal verbatim, naming the target it failed on
