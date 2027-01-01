---
name: ai-mcp-mcp-skill-over-mcp-async-census-fathom-shaders
description: >-
  Census, extract, resolve, and disassemble the compiled shaders of a Unity
  title with fathom's four shader tools: `census_unity_shaders` (class-48
  payload identity, the program-marker census, and the Material -> Shader
  binding join), `extract_unity_shaders` (verbatim payloads, census documents,
  and container carving), `resolve_unity_shaders` (the compiled-blob tail —
  compiler-platform table plus LZ4 segments — carved to DXBC containers and
  decompiled via the system vkd3d-compiler / spirv-cross route), and
  `disassemble_shader_bytecode` (DXBC containers and SPIR-V modules: RDEF
  reflection, signature tables, entry points, debug names). Use when a Unity
  title's shaders must be inventoried, their property contracts read, their
  programs recovered or disassembled, or a closure census must account for the
  shader class. Trigger keywords: census_unity_shaders, extract_unity_shaders,
  resolve_unity_shaders, disassemble_shader_bytecode, class 48, DXBC, SPIR-V
  disassembly, Unity-wrapped.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: shader-capability-20261220
  content_label: sfw
  covers_tools:
    - census_unity_shaders
    - extract_unity_shaders
    - resolve_unity_shaders
    - disassemble_shader_bytecode
  generated_from: live tool runs (fathom main da84dcf, worktree build) on Maji_Iki 0.551, 2026-12-20 + operator enrichment
---

# Fathom shader census — class 48, compiled programs, bytecode disassembly

> The shader rungs landed 2026-12-20 (fathom main `da84dcf`,
> 328 tools). Before this landing the estate's whole compiled-shader
> position was one sentence in `game-re-read-bundle-native`:
> class 48 has "no native layout route — parsed-form only, compiled
> blob opaque by design". That sentence is cured (see the dated cure
> note in that skill). Where this file and the live server disagree,
> the live server wins — re-derive with `session_info` and a fresh
> tools/list.

## What a shipped Shader object actually is

A Unity Shader (class 48) payload carries no ShaderLab source — the
source text is stripped at build time. What it does carry:

1. **The parsed form**: the shader's property contract (names,
   descriptions, attributes, types, defaults) in a serialized layout,
   followed by subshader/pass/state records and the program section.
2. **The compiled-blob tail** (Unity ≥ 5.5 layout): a per-platform
   table (compiler-platform ids, segment offsets, compressed and
   decompressed lengths) and an LZ4-block-compressed blob holding each
   platform's compiled programs (keyword variants concatenated, each
   preceded by its parameter block). For the D3D11 platform the
   programs are standard DXBC containers.

The four tools divide the work by artefact form. Census reads the
parsed form and the payload's markers; resolve unwraps the tail and
decompiles; extract writes payloads and validated containers to disk;
disassemble reads standalone containers and modules, wherever they
came from.

## The workflow — how the family composes

1. **Census first** (`census_unity_shaders` on the *_Data
   directory): the population, the property contracts, the
   program-format verdict per shader, and which Materials bind which
   shader. Every later claim answers to these counts.
2. **Resolve when the programs are the deliverable**
   (`resolve_unity_shaders`, same target): the tail scan validates
   (platform table parses, every segment's LZ4 stream decompresses to
   exactly its declared length, the D3D11 segment carves at least one
   structurally valid DXBC container), carves, censuses, and — unless
   `decompile: false` — decompiles each program (DXBC → SPIR-V via
   vkd3d-compiler, SPIR-V → HLSL via spirv-cross, GLSL fallback, D3D
   assembly last). A payload whose tail never validates is reported
   metadata-only, never guessed at.
3. **Extract when bytes must move** (`extract_unity_shaders` with
   `output_dir`): payload `.bin` verbatim, census `.json` per shader,
   `.dxbc` only for regions that validate as standalone containers.
   Wrapped regions are never carved — presenting a wrapper as a
   container is the failure this family exists to prevent.
4. **Disassemble standalone artefacts** (`disassemble_shader_bytecode`
   on a file or a directory of files): carved `.dxbc` from step 2/3,
   estate-compiled `.spv`, loose containers from any source. Files
   that are neither DXBC nor SPIR-V are refused by name in their own
   entry.

## Tool sections

### `census_unity_shaders` — target: a *_Data directory

Per SerializedFile: every class-48 object with `path_id`,
`payload_bytes`, `sha256`; the parsed-form record; the
program-marker census; `program_format`; `bound_materials`.

- **Parsed form.** The property walk is implemented for the **Unity
  6000 generation layout** (measured byte-exact on Unity 6000.2.8f1):
  outer name, then per property — name, description, attributes,
  type (Color/Vector/Float/Range/Texture/Int/Bool), flags, the
  four-float default (a Range property's default vector is
  (default, min, max, 0)), default-texture name, and one trailing
  word carried raw as `default_texture_tail` (2 on texture
  properties, 1 on others in every measured payload; semantics not
  asserted). Other generations are reported
  `parsed_form: {layout: "not_implemented", scope: "payload_only"}`
  with the file's version named — never guessed at.
- **The section after the property list is NOT walked** (subshader /
  pass / state records): the record carries
  `unwalked_section_bytes` and the marker census instead of a
  structure this rung cannot validate.
- **Program markers.** Counts of DXBC / SPIR-V magics and the DXBC
  chunk fourccs (SHDR, SHEX, RDEF, ISGN, OSGN, DXIL, SFI0, STAT,
  IFC4), plus full header validation of every DXBC magic.
  `program_format` is one of `dxbc_containers` (at least one magic
  validates as a standard container), `unity_wrapped` (markers
  present, no container validates — the Unity 6000 storage form),
  `spirv`, or `none`.
- **Bindings.** `bound_materials` joins the same file's Material
  parse: the names of Materials whose shader pointer is a same-file
  pointer to this shader. Cross-file pointers are not asserted here.
- **Verification (Maji_Iki 0.551, Unity 6000.2.8f1):** 66 shaders,
  391 properties, 0 unresolved walks, all 66 `unity_wrapped`; the
  §1.11 reference shader (sharedassets0.assets path_id 475,
  `UI/Unlit/DetailAdd`) walks 22 properties with semantically exact
  defaults (stencil 8 / 255, colour mask 15, sector-clip 360°) and
  binds 14 Materials.

### `extract_unity_shaders` — target + output_dir

The census walk with writes: per shader a manifest entry, the
payload `.bin` (verbatim), the census record `.json`, and one
`.dxbc` per **validated** container in the payload. Writes ride the
shared `UNITY_EXTRACT_BYTES_MAX` (4 GiB) budget; entries past it are
recorded `skipped_budget` in the manifest, never silently dropped.
Task-capable (long extractions run as MCP tasks). Verification:
Maji_Iki 0.551 extracted 66/66 shaders, 132 files, 1,028,984 bytes,
no notes.

### `resolve_unity_shaders` — target (+ optional output_dir, decompile flag)

The compiled-program rung (sibling lane's build; this skill operates
it). Validated tail scan → LZ4 segment decompression → DXBC carve →
per-program census (stage, shader model, chunk directory, signature
semantics, SHA-256) → decompilation through the system
vkd3d-compiler / spirv-cross route, with the route and output hash
recorded per program. **Decompilation recovers the compiled
programs' mathematics — signatures, constants, and the arithmetic
the GPU runs. It does NOT recover the original ShaderLab source
text, its identifier names, or its comments; nothing in the output
may be read as the original source.** Programs past
`UNITY_SHADER_PROGRAMS_MAX` (8,192) are recorded `skipped_cap` with
census facts intact. Task-capable via the extraction class.
Verification: Maji_Iki 0.551 — 66 shaders resolved; a
`decompile: false` census run carved 459 D3D11 programs; the lane's
decompile sweep over the same build produced carved `.bin` + `.spv`
pairs per program under its seat.

### `disassemble_shader_bytecode` — target: a file or directory of files

- **DXBC**: header validation (magic, container version 1, total
  size and chunk table inside the bytes), then per chunk — RDEF
  decoded to creator, constant buffers (variables with types), and
  bound resources; ISGN/OSGN decoded to signature entries (semantic
  name + index, system-value id, component-type id, register, mask);
  SHEX/SHDR to stage, shader model, declared length, and an opcode
  histogram over the token walk. **Opcodes are reported by number** —
  the census does not carry a D3D opcode-name table, because a
  mislabelled census is worse than a numbered one.
- **SPIR-V**: header (version, generator, id bound), OpEntryPoint
  records, OpName / OpMemberName debug names, and an opcode
  histogram with names for the structural core instruction set
  (header/debug/types/constants/functions/control flow); any other
  opcode is reported by number.
- **Refusals are named, per file**: a DXBC magic with no valid
  container header is refused as such; a DXBC magic at a nonzero
  offset is refused as **Unity-wrapped program storage** (route it
  to `resolve_unity_shaders`, do not carve it by hand); anything
  else is refused as unrecognized. Task-capable.
- **Verification:** a carved Maji_Iki vertex program (784 B) decoded
  to chunks ISGN/OSGN/SHDR, vertex shader model 4.0, 21 tokens, and
  the exact signatures (in: POSITION/TEXCOORD/COLOR; out:
  TEXCOORD/SV_POSITION/COLOR); its SPIR-V conversion decoded to 168
  instructions, entry point `main`, and the vkd3d debug names; the
  raw path_id-475 payload was refused by name with the DXBC magic
  located at offset 6231.

## Failure modes and near-miss neighbours

- **`unity_wrapped` is a verdict, not an error.** It means the
  payload's programs are in Unity's wrapped storage; the route is
  `resolve_unity_shaders`. Never hand-carve offsets from the marker
  census into `.dxbc` files.
- **A non-6000 title censuses payload-only.** That is the named
  scope of the walk, not a defect to work around by guessing the
  older layout. The legacy-generation walk is a separate rung when
  a title demands it, proven against that title's artefacts.
- **Decompiled text is mathematics, not source.** Feeding it to a
  "recovered source" claim fails the honesty contract of the whole
  family; the recovery workflow lives in
  `game-re-recover-shader-effects`.
- **Near misses:** `census_unity_media_objects` counts media classes
  only (no shader surface); `extract_unity_payloads` slices payloads
  by class without the shader records or the binding join;
  `disassemble_bytes` is a generic byte disassembler with no shader
  container knowledge.

## Bounds (named, in fathom-core limits)

`UNITY_SHADER_OBJECTS_MAX` 100,000 retained per file ·
`UNITY_SHADER_PROPS_MAX` 4,096 per payload ·
`UNITY_SHADER_STRING_BYTES_MAX` 65,536 ·
`UNITY_SHADER_MARKERS_MAX` 4,096 · `UNITY_SHADER_PROGRAMS_MAX`
8,192 · `DXBC_TOKENS_MAX` / `SPIRV_INSTRUCTIONS_MAX` 1,000,000 ·
`SHADER_BYTECODE_FILES_MAX` 4,096 · extraction rides
`UNITY_EXTRACT_BYTES_MAX`. A bound hit is a named refusal or a
reported truncation — never an unbounded retry.

## Guardrails

- Preconditions: the Unity title's *_Data directory or Shader payloads are in hand and the shader tools' target generation (Unity 6000 walk) is established for the title.
- Forbidden: hand-carving DXBC programs at marker offsets (unity_wrapped is a verdict, not an error); claiming decompilation recovers original ShaderLab source, names, or comments; guessing a legacy-generation layout the walk does not implement.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the shader census (population, property totals, program-format verdicts, Material→Shader join), extracted payloads, resolved DXBC/SPIR-V programs, and disassembly readings.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: census counts are deterministic over the same title; resolved programs come only from the validated tail-scan route and disassemble with real signatures.
- Failure output: the tool's refusal verbatim, naming the target it failed on
