# Fathom surface history — the dated strata (reference annex)

Moved verbatim from SKILL.md (2026-12-24, maintenance-suite SKILL_TOO_LONG cure). The sections below are the original text, unedited, in their original order. In the body, the Handshake discipline section stood between the 2026-12-10 stratum and the 2026-12-16 stratum; it remains in SKILL.md. Each stratum superseded the counts of the ones before it; the body's later sections carry the current surface.
## Surface — verified 2026-12-08 from the /opt binary

Default (core) profile: **14 tools** — the eight core
RE tools plus the folded-in intake gates
`scan_gguf_artifact` and `scan_model_artifact` (the
standalone /opt gguf-radar and model-gate installs are
the same gates in CLI form; see models-gguf-radar-scan and
models-gate-run) plus the four corpus-screen intake
tools on the core spine — `intake_declare` and
`intake_verify_declaration` (read-class),
`intake_preflight` and `intake_screen` (execute-class,
default-deny) — landed with the intake fold,
2026-12-10. Full profile: **271 tools** (verified
2026-12-10 from the /opt binary: doctor reports total 271,
available 270, 1 not_implemented; the 262nd and 263rd tools are census_uasset,
landed with the loose-.uasset rung, and census_zen_package,
landed with the Zen/IoStore front-end — READINESS rows 9 and 2;
the 264th–267th are the C-12 MV conversion rung —
convert_mv_desktop, verify_mv_desktop, transcode_mv_audio,
convert_mv_android — execute-class and default-deny;
the 268th–271st are the four intake tools above).
Per-pack totals (core + pack): apple 16, art 19,
games 105, ghidra 138, js 20, managed 15, media 23,
observe 27, web 20 (per-pack totals re-measured
2026-12-10 from the refreshed binary; every pack moved
+4 with the intake fold's core-spine tools, on top of
the earlier games moves across the .uasset, PCK, Zen,
and MV landings).

## Surface — refreshed 2026-12-10 (supersedes the counts above)

The 2026-12-08 section above stands as its dated evidence
record; its counts are superseded by the refreshed /opt
build (main `4d03fbaa`, the serve-verdict composition
landing). Per §8 of
`~/workspace/sglang-fleet-20261208/INTEGRATION.md` (fan-out
lane A, 2026-12-10): default profile **15 tools** / 0
not_implemented; full profile **272 total** — 271
available + 1 not_implemented. The +1 on both surfaces is
`scan_serve_verdict`, the serve-verdict surface that
landed with that composition.

## Surface — refreshed 2026-12-16 (supersedes the counts above)

Re-probed firsthand from the /opt binary (modern-era
`server/discover` + `tools/list`, protocolVersion
`2026-07-28`): binary sha256 `c9e1bbbd…` (the 2026-12-10
install pin above is superseded), server version 0.2.0,
server.json generated-from sourceCommit `f9c1319`
(2026-12-16). **Full profile: 292 tools.** Explicit
`--profile core`: **17 tools** (the 2026-12-10 core set
plus `build_reconstruction_obligation_ledger`,
`census_combined_app`, `compare_artifacts`,
`delete_reconstruction_proof`, `export_evidence_bundle`,
`intake_cue_translation`, `session_info`, `spec_record`,
`verify_evidence_bundle`, `verify_reconstruction_proof`
— the core spine is no longer only the eight RE tools
plus intake/scan gates). Per-pack totals (core + pack),
re-measured the same day: apple 19, art 22, games 123,
ghidra 141, js 24, managed 18, media 28, observe 30,
web 23. Caveat: a bare `fathom serve` on primo currently
answers the full 292, because the operator XDG config
(`~/.config/fathom/fathom.toml`) sets
`tool_profile = "full"` — always name `--profile`
explicitly when a profile's count is the claim.

## Surface — refreshed 2026-12-18 (supersedes the counts above)

Re-probed firsthand from the /opt binary after the CE
programme L1 landing (main `f8daeed`, source stamp
`1837403`): binary sha256 `0e2332d0…`, server version
**0.3.0** (0.2.0 → 0.3.0 for this landing). **Full
profile: 301 tools** (297 + 4). Explicit `--profile core`:
**17 tools** (unchanged). Per-pack totals moved only in
observe: **34** (30 + 4); all other packs as in the
2026-12-16 section. The +4 are the memory-scan family —
`scan_new`, `scan_next`, `scan_results`, `scan_aob`
(provider `process`, observe-class, named in the live
config's allow_tools since 2026-12-18) — over the new
seat-session spine (`fathom_core::seat`; handles issued
by `fathom seat issue`, never a bare PID; design §5 of
the CE adaptation programme). The family's procedure
skill is `ai-mcp-mcp-skill-over-mcp-async-scan-fathom-memory`.

## Surface — refreshed 2026-12-18, L2 (supersedes the counts above)

Re-probed firsthand from the /opt binary after the CE
programme L2 landing (main `9cb3410`, source stamp
`fff403a`): binary sha256 `840d81b9…`, server version
**0.4.0** (0.3.0 → 0.4.0 for this landing). **Full
profile: 305 tools** (301 + 4). Explicit `--profile
core`: **17 tools** (unchanged). Per-pack totals moved
only in observe: **38** (34 + 4); all other packs as in
the 2026-12-16 section. The +4 are the pointer family —
`pointermap_snapshot`, `pointer_scan`, `pointer_rescan`,
`session_table` (provider `process`, observe-class,
named in the live config's allow_tools since 2026-12-18)
— over the same seat-session spine, plus the
`fathom-session-table/1` artefact format in
`fathom_core::session_table`. The family's procedure
skill is `ai-mcp-mcp-skill-over-mcp-async-trace-fathom-pointer-chains`.

## Surface — refreshed 2026-12-18, L4 (supersedes the counts above)

Re-probed firsthand from the /opt binary after the CE
programme L4 landing (main `b637780`, source stamp
`140ea34`): binary sha256 `0f9b3839…`, server version
**0.5.0** (0.4.0 → 0.5.0 for this landing). **Full
profile: 308 tools** (305 + 3). Explicit `--profile
core`: **17 tools** (unchanged). Per-pack totals moved
only in observe: **41** (38 + 3); all other packs as in
the 2026-12-16 section. The +3 are the watchpoint
family — `watch_set`, `watch_hits`, `watch_clear`
(provider `process`, observe-class, named in the live
config's allow_tools since 2026-12-18) — over the same
seat-session spine: hardware watchpoints (DR0–DR3)
programmed by a ptrace helper agent,
`/opt/fathom/bin/fathom_watch_agent` (sha256
`0e5a6d0f…`; the workspace forbids unsafe in library
code, so the ptrace surface lives in that bin), with
hits persisted as `fathom-watch-census/1` artefacts —
the shape the session table's `watchpoints` section
carries (`WATCH_CENSUS_FORMAT_TAG` in
`fathom_core::session_table`). The family's procedure
notes live in `ai-mcp-mcp-skill-over-mcp-async-run-fathom-dynamic-census` (the live-route
section).

## Surface — refreshed 2026-12-18, L3 (supersedes the counts above)

Re-probed firsthand from the /opt binary after the CE
programme L3 landing (main `f0ae83a`, source stamp
`e6aed5f`): binary sha256 `141d94e0…`, server version
**0.6.0** (0.5.0 → 0.6.0 for this landing). **Full
profile: 310 tools** (308 + 2). Explicit `--profile
core`: **17 tools** (unchanged). Per-pack totals moved
only in observe: **43** (41 + 2); all other packs as in
the 2026-12-16 section. The +2 are the dissect family —
`dissect_structure`, `dissect_compare` (provider
`process`, observe-class, named in the live config's
allow_tools since 2026-12-18) — over the same
seat-session spine: layout recovery from instance
buffers (type probing + cross-instance comparison,
caller hints outranking the heuristics), with recovered
structures carried as the typed `structures` section of
`fathom-session-table/1` (`DissectedStructure` /
`DissectedField` / `FieldType` in
`fathom_core::session_table`; content-derived ids
`struct-<16hex>`; an unnamed structure takes its
content id as its name). The family's procedure skill
is `ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures`.

## Surface — refreshed 2026-12-18, L5 (supersedes the counts above)

Re-probed firsthand from the /opt binary after the CE
programme L5 landing (main `c159071`, source stamp
`81aa103`): binary sha256 `a63d4302…`, server version
**0.7.0** (0.6.0 → 0.7.0 for this landing). **Full
profile: 314 tools** (310 + 4). Explicit `--profile
core`: **17 tools** (unchanged). Per-pack totals moved
only in observe: **47** (43 + 4); all other packs as in
the L3 section. The +4 are the mono runtime family —
`mono_attach`, `mono_enum`, `mono_instances`,
`mono_resolve` (provider `process`, observe-class,
named in the live config's allow_tools since
2026-12-18) — over the same seat-session spine,
speaking the `fathom-mono-collector/1` protocol to the
seat-only collector (crate `fathom-mono-collector`,
installed at `/opt/fathom/lib/libfathom_mono_collector.so`,
sha256 `08f8c6ce…`) that the seat harness preloads into
the target: runtime census for Mono and IL2CPP targets
(content-derived census ids `mono-<16hex>`), live
instance search with its mechanism and bound named
(IL2CPP liveness-from-statics; Mono static-root walk
rooted in the class's own image), and member resolution
(method → native address, instance field → byte offset,
static field → value). The family's procedure skill is
`ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-runtime`. The Unity-player gate variant
stands ready and waits on a licensed Editor build (the
Owner's account act); the IL2CPP backend is gated
meanwhile against a mock host exporting the real
`il2cpp_*` surface.

## Surface — refreshed 2026-12-18, L6 (supersedes the counts above)

Re-probed firsthand from the /opt binary after the CE
programme L6 landing (main `68c0752`, source stamp
`eb62da8`): binary sha256 `385c67d1…`, server version
**0.8.0** (0.7.0 → 0.8.0 for this landing). **Full
profile: 316 tools** (314 + 2). Explicit `--profile
core`: **17 tools** (unchanged). Per-pack totals moved
only in observe: **49** (47 + 2); all other packs as in
the L5 section. The +2 are the patch-script family —
`patch_check` (observe class) and `patch_apply`
(execute class; provider `process`, named in the live
config's allow_tools since 2026-12-18, 51 entries) —
the programme's only target-writing surface. A patch
script (`fathom-patch-script/1`) is inspectable data:
named byte patches bound to sites resolved by AOB
pattern (exactly-one-hit), module offset, or an L2
pointer chain, each with asserted original bytes and
an equal-length write. `patch_check` resolves and
verifies dry, writing nothing. `patch_apply` enable
is all-or-nothing (resolve + assert all, write all,
verify all, rollback from captured originals on any
failure) and appends a `fathom-patch-record/1` to the
named session table, carrying the seat session's
purpose as its authorisation; disable is record-exact
— it restores the open enable record's captured
originals only while the live bytes still equal the
recorded written bytes, and refuses by name
(RevisionConflict) when anything changed underneath.
The family's procedure skill is `ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts`.
With L6 the CE programme's build lanes (L1–L6) are
complete; L7/L8 remain deferred on the Owner's word.

## Sprite-class surface — landed 2026-12-18, fathom 0.9.0 (recorded 2026-12-19)

Fathom 0.9.0 added the Sprite-class surface
(`parse_sprite`) — before it, fathom recovered **zero**
sprites and the class was oracle-only. Unity 6000
serializes one extra field, `m_ScriptableObjects` (a
counted PPtr array after `m_Bones`); `parse_sprite`
races the classic layout against the 6000-era tail
variant, and a variant wins only by closing the
payload exactly. Proof of record (Maji_Iki, Unity
6000.2.8f1): **5,201/5,201 sprites**, field agreement
**434/434**, total extraction **6,649 → 11,850**. The
procedure lives in `ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games`.

## Surface — refreshed 2026-12-18, Zen-schema recovery (supersedes the counts above)

Re-probed firsthand from the /opt binary after the
Zen-schema recovery landing (main `2a0b116`, source
stamp `d110fc8`): binary sha256 `5500b977…`, server
version **0.9.2** (0.9.1 → 0.9.2 for this landing).
**Full profile: 317 tools** (316 + 1). Explicit
`--profile core`: **17 tools** (unchanged). Per-pack
totals moved only in games: **128** (core + pack,
re-measured from the binary at this landing); all
other packs as in the L6 section. The +1 is
`recover_zen_schema` (fathom-native, provider
`unreal_pe_schema`, observe class): it recovers a
UE5 Zen/IoStore title's .usmap property schema from
the shipping executable's static registration data
alone — class/enum records, struct descriptors, and
the lazy-getter statics table whose +0x08 slot
carries the super struct's getter; the registration
helper is discovered mechanically and supers that
are statically unnameable fail closed (owner
excluded and named, never guessed). It emits .usmap
v4 (the writer is `serialize_usmap` in usmap.rs; v0
cannot carry explicit enum values).
`extract_unreal_cooked_values` gained an optional
`schema` argument on the same landing: per-export
CDO payloads decode through the schema, failures
are named `decode_refusal` values, and the
schema-less path is byte-identical (ikisaw baseline
digest `26589505…` reproduces; with the recovered
schema, 48,946 of 71,054 exports decode — the
refusal mass is the MovieScene family, whose
channel structs serialize natively).

## Surface — refreshed 2026-12-19, Zen walker native-struct cure (supersedes the counts above)

Re-probed firsthand from the /opt binary after the
native-struct landing (main `7515696`, source stamp
`fad6ec0`): binary sha256 `7589b3f7…`, server
version **0.9.5** (0.9.4 → 0.9.5 for this landing).
**Full profile: 318 tools** (unchanged count — no
new tools; the census pin in fathom-cli
composition.rs holds at 318, re-measured by its
test at this landing). The Zen walker
(`ZenWalker::read_struct` in usmap.rs) now decodes
the natively serialised struct family that appears
as slots inside unversioned streams: `FrameNumber`
(a bare i32), `MovieSceneFrameRange` (two
`FrameNumberRangeBound`s of {Type u8, Value i32},
Value carried even for Open bounds),
`MovieSceneFloatChannel` / `MovieSceneDoubleChannel`
(the full native channel frame — bulk Times and
per-key value arrays with the 24-byte tangent
block, DefaultValue, TickResolution, KeyHandles).
Each native reader validates its own framing
(element sizes, paired counts, enum bytes, the
default-value flag, a positive tick denominator)
and refuses by name rather than emit a partial
value; every other refusal is exactly as
fail-closed as before. The converter path also
resolves an export's schema class from the package
header's ScriptObjects-resolved class name (a hint
that can only name a class the schema carries),
which cures the `class_unresolved` family for
exports whose names cannot prefix-match (UMG
widget animations). On the ikisaw corpus with the
recovered schema (sha `b2a48142…`): decoded
14,356 → **61,434** of 71,054 (partial 726
unchanged, not_decoded 55,972 → 8,894); the
MovieScene family went 243 attempted / 0 decoded
(187 `schema_mismatch` + 56 `class_unresolved`) →
**243 / 243 decoded**. The schema-less converter
baseline reproduces exactly (42 curves / 130 keys,
twin runs byte-identical, same 4 curve refusals).
Converter-layer residuals, named in the lane
record: 56 widget MovieScenes carry no
TickResolution in their streams (their channels
carry (60000, 1) natively), 186 sequences assemble
empty under the converter's binding-name tranche,
and 1 refuses a negative playback start by design.

