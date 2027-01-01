---
name: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata
description: >-
  Decode packed IL2CPP metadata of the miHoYo packing class
  (MHY-headed global-metadata.dat + startup-metadata.dat) with
  fathom's decode_packed_il2cpp_metadata tool: descriptor
  location by signature and self-validation, descriptor-derived
  tables, per-record-class transforms, loud-failure identities,
  decoded.json + manifest.json outputs. Proven on one instance
  (the ZZZ build decoded by the M5 static-RE lane). Use when a
  lane faces an MHY-packed IL2CPP title's metadata, needs its
  image/method tables or token-to-name resolution, or is
  checking whether a new build still matches the packing
  class. Trigger keywords: packed IL2CPP, MHY metadata,
  global-metadata.dat, startup-metadata.dat,
  decode_packed_il2cpp_metadata, packed metadata descriptor.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-packed-decoder-20261217
  content_label: sfw
---

# Packed IL2CPP metadata — the fathom decoder

## What this is

Some IL2CPP titles ship their metadata packed: the global
metadata blob carries an `MHY\0` magic instead of the stock
IL2CPP header, the tables the stock format indexes directly
are relocated and resized by a descriptor struct inside
GameAssembly, and several record classes sit under
per-record transforms. Stock IL2CPP tooling reads none of
it. The estate's recovery of this packing class is the M5
static-RE lane's record (hatch
`~/workspace/zzz-runtime-dump-20261216/AMENDMENT-M5-20261217.md`,
§P2 is the transform specification); the decoder is codified
in fathom as the tool **`decode_packed_il2cpp_metadata`**
(provider `managed`, Observe class; module
`crates/fathom-managed/src/packed_il2cpp.rs` on the fathom
mirror, primo `~/.GH/Qompass/fathom`).

## Inputs and outputs

Inputs (all three required, each under a configured target
root):

- `target` — the GameAssembly PE carrying the descriptor.
- `global_metadata` — the MHY-headed global blob
  (`global-metadata.dat`).
- `startup_metadata` — the startup metadata file
  (`startup-metadata.dat`).
- `output_dir` — under a configured target root; receives
  the outputs. As an Observe-class tool it must also be
  named in the config's `allow_tools`.

Outputs:

- `decoded.json` — `images` (index, name_id, name,
  type_start, type_count, assembly_index, plus the four
  reference fields), `assemblies` (the 16-byte source
  fully field-decoded; the 44-byte source at its
  post-keystream stage — see Limits), `methods` (index,
  type_index, owning image name, token, name_id, name,
  f0, f12, tail hex), `pairs` (the startup pair table's
  count and in-range characterisation).
- `manifest.json` — input SHA-256s and sizes, the
  recovered descriptor directory, counts, and validation
  outcomes; the tool's evidence envelope carries the same
  facts as findings.

## How the decode works

1. **Descriptor location.** The descriptor struct (105
   dwords) is found by scanning the PE's sections at
   4-byte alignment for the format magic `MHY\0` followed
   by a zero dword, then accepting a candidate only when
   its decoded directory is self-consistent (image count
   from the image-table size equals the assembly count;
   every table extent fits the supplied files) **and** a
   full decode under it passes every identity below. Zero
   or multiple accepting candidates is a loud failure. No
   build-specific offset, size, or count is embedded in
   the tool; the only constants are the format class's
   reader-code constants (per-field deobfuscation,
   keystreams, and the 0x198 global base the reader code
   itself applies).
2. **Directory.** Each field deobfuscates with its own
   XOR or ADD constant (M5 §P2): string-blob offset,
   method-table offset and byte size, type- and
   field-table byte sizes, image-table byte size and
   startup offset, assembly count and both assembly
   source offsets, pair-table offset and byte size.
   Counts come from byte sizes by the record strides
   (images 40 B, methods 30 B, types 80 B, fields 12 B,
   pairs 8 B).
3. **Strings.** A string id packs length in its top byte
   and blob offset in its low 24 bits. The bytes sit
   under a seeded XOR keystream: the seed mixes the
   id's offset through two code constants; word *j* XORs
   with seed + *j* · step (all mod 2⁶⁴, little-endian).
4. **Images** (40 B records in the startup file, offset
   from the descriptor): a per-index keystream
   (index · 0x62C3 XOR a constant, multiplied, shifted,
   multiplied) yields K and K2 = K + a constant; each
   field is a stored dword minus K (or K2, with one XOR
   variant) plus its own constant.
5. **Assemblies.** The 16-byte source (offset from the
   descriptor) decodes fully under its per-index
   keystream C_i, including the image-array index field
   (−1 = null). The 44-byte source decodes through its
   per-index keystream K′_i only (see Limits).
6. **Methods** (30 B records in the global blob, stored
   plain): five dwords (two uninterpreted, name id,
   declaring-type global index, token) plus a 10-byte
   tail. The owning image comes from the image records'
   type_start/type_count partition — the route around
   the build's obfuscated type resolver.
7. **Pairs.** The startup pair table (offset and size
   from the descriptor) is stored plain; the decoder
   characterises it (count; how many first dwords name
   an in-range method index) without interpreting it.

## Validation identities (loud failure, no partial output)

Any violation aborts the decode with a typed error naming
the failed check, before any output file is written:

- the global blob carries the MHY magic;
- the descriptor directory is self-consistent (above);
- every image record's `assembly_index` equals its index;
- image type ranges are contiguous from zero — each image
  starts where the previous ended — and end at or before
  the type table's element count (the proven instance's
  partition covers 100,859 of 100,861 elements, leaving a
  2-element unowned tail; the M5 record's prose sum is
  corrected by its own decoded output on this point);
- every method token is in 0x06000000..=0x06FFFFFF;
- every method's declaring type is inside the partition;
- the (image, token) key space is a bijection — a
  duplicate key is a failure, not a statistic.

## Running it

```sh
fathom --config <fathom.toml> --profile full \
  tool decode_packed_il2cpp_metadata \
  '{"target": ".../GameAssembly.dll",
    "global_metadata": ".../global-metadata.dat",
    "startup_metadata": ".../startup-metadata.dat",
    "output_dir": ".../out"}'
```

The config must list every artefact's directory (or a
parent) in `target_roots` and the tool in `allow_tools`.
The same call works over the MCP face under the `full` or
`managed` profile.

**Corrupted-input control** (run it on any new instance
before trusting a decode): copy the startup file, flip
one byte in image record 0's assembly-index dword (file
offset 12 when the image table sits at startup offset 0),
and call the tool against the copy — it must refuse with
an `image_assembly_identity` error and write nothing.

## Proven instance and evidence

One instance is proven end to end: the Zenless Zone Zero
build in the runtime-dump seat (primo
`/mnt/bulk2/zzz-runtime-dump-20261216/`). The fathom tool
reproduces the M5 reference decode exactly — 175 images,
889,135 methods, 670,967 pairs, (image, token) bijection
with zero collisions, and the ground-truth join at
53,541 of 53,543 codegen pairs (the two misses are
ground-truth-side: UnityEngine.PhysicsModule.dll tokens
0x060008c2/0x060008c3, beyond that image's maximum packed
token 0x0600024d). The decoder's own assembly image-index
observation on this instance is 175/175. Standing
verification lives in the module: synthetic-fixture unit
tests, reference-vector keystream anchors, a
corrupted-input unit control, and an env-gated seat test
(`FATHOM_PACKED_IL2CPP_SEAT`, with
`FATHOM_PACKED_IL2CPP_HEADS` and optionally
`FATHOM_PACKED_IL2CPP_REFERENCE`) that re-runs the full
acceptance when pointed at the artefacts. Lane record:
hatch
`~/workspace/zzz-runtime-dump-20261216/FATHOM-CODIFY-RECORD.md`.

## Limits — read before reuse

- **One proven instance.** The transform constants are
  the packing class's reader-code constants as recovered
  from this build. Another build of the same class should
  decode if its descriptor validates; that is a
  hypothesis the validation identities test on every run,
  not a proven generality. Other packers and other
  titles are out of scope until separately recovered.
- **The 44-byte assembly source is stage-1 only.** The
  recovered specification enumerates its keystream but
  not its per-field constants; its records are emitted
  as post-keystream dwords (`b_stage1_dwords`). The
  16-byte source is fully decoded.
- **Type and field table contents are not emitted.**
  Their descriptor geometry is recovered and the type
  partition is used for method attribution; per-type and
  per-field records are not part of this decoder's
  output. Type *names* beyond image and method names are
  likewise not produced — the build's type resolver is
  VM-obfuscated and was routed around, not penetrated
  (M5 record, named remainder).
- The pair table is characterised, not interpreted: the
  estate's coverage rule for it is codegen-side (M5
  §P3), and pair semantics beyond the in-range count are
  not claimed here.

## Guardrails

- Preconditions: the title's global-metadata.dat carries the MHY packing (MHY-headed, with its startup-metadata.dat) and the descriptor validates by signature and self-validation before any table is read.
- Forbidden: forcing the stock IL2CPP header parse onto a packed blob; emitting partial output from a decode whose validation identities failed — failure is loud and total, by design; claiming type/field table contents or type names this decoder does not emit.
- Stop conditions: any validation identity fails — stop; the failure identity is the result, with no decoded.json or manifest.json issued from the failed run.
- Owner-escalation acts: recovering a new packing class or packer stays a separate RE act under its own authorization; this skill decodes the proven MHY class only.

## Outputs

- Artefacts: decoded.json + manifest.json: the descriptor-derived tables (image and method tables, token-to-name resolution) for the packed build.
- Homes: the calling lane's record home; this skill writes nothing of its own.
- Formats: decoded.json + manifest.json in the decoder's own shapes, with the validation identities recorded.
- Verification: the decode self-validates: descriptor signature and self-validation, per-record-class transforms, and the loud-failure identities all pass before output lands.
- Failure output: the failed validation identity named verbatim; no partial output is issued.
