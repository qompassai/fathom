---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-managed-code
description: >-
  Inspect managed binaries with fathom's managed pack: decode the packed (MHY)
  IL2CPP metadata class into decoded.json + manifest.json with every
  structural identity checked before any output, and inventory stock .NET
  assemblies (identity, types, methods, P/Invoke, signature digests, #US
  strings) — including the honest managed:false finding for a native PE.
  Covers 2 fathom tools, each with a full section (call shape, worked example,
  verification, near-miss neighbours, failure modes). Use when a .NET assembly
  must be inventoried (what types, methods, P/Invokes, and user strings it
  declares), a PE must be classified managed vs native (with the NativeAOT
  screen), or a packed IL2CPP title's global/startup metadata must be decoded
  into image/assembly/method tables. Trigger keywords:
  decode_packed_il2cpp_metadata, inspect_managed_assembly, packed IL2CPP, MHY
  metadata, GameAssembly, global-metadata.dat, ECMA-335, TypeDef, MethodDef,
  ImplMap, NativeAOT screen, managed assembly inventory.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - decode_packed_il2cpp_metadata
    - inspect_managed_assembly
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom managed code — packed IL2CPP metadata decode and .NET assembly inventory

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two managed-binary questions, two instruments, and choosing between them is the routing this skill exists for. A stock .NET assembly's ECMA-335 tables are `inspect_managed_assembly`'s inventory; an IL2CPP GameAssembly from the packed-metadata (MHY) class carries its metadata transformed in companion blobs, and only `decode_packed_il2cpp_metadata` undoes that packing — by locating the descriptor through signature + self-validation, never by build-specific offsets, and by checking every structural identity the format guarantees before a single output byte is written. The packed decoder is also the subject of the pre-existing lane skill `ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata`, a different artefact carrying the packing class's deep record: this folded skill cross-references it for the class's provenance and recovered-spec detail, and does not duplicate or replace it.

## The workflow — how the family composes

1. **Classify first with `inspect_managed_assembly`** on the PE in question: a managed result gives the ECMA-335 inventory directly (carry its cil_bodies unknown — bodies are not decoded); a managed:false result with the NativeAOT screen closes the stock-.NET question for that file.
2. **Route to the packed decoder only on the packed class's evidence**: a GameAssembly PE accompanied by global-metadata.dat + startup-metadata.dat companions. `inspect_managed_assembly` does not undo packing, and the decoder does not fall back to a stock parse — neither substitutes for the other.
3. **`decode_packed_il2cpp_metadata`** with all four arguments (target, global_metadata, startup_metadata, output_dir under a target root). Read the three findings in order: descriptor (all 14 directory fields), decode_counts (counts WITH their validation facts at designed values), outputs (decoded.json pinned by SHA-256). Status is partial by design — the assembly_b_field_semantics unknown travels with every citation.
4. **A refusal is the result, not an obstacle**: integrity mismatch, bad MHY magic, no self-validating descriptor candidate, or an unresolvable input each abort with no output written — never retry by guessing a descriptor offset, and never present a partial decode (the tool writes none).
5. **Generality discipline**: the positive proof is the synthetic MHY instance; the class's one proven real instance is seat-held. Cite decoded real-world output as the tool's hypothesis being exercised, with the synthetic proof as the graded ground — for the class record itself, see the lane skill `ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata`.

Stop conditions: an inventory or decode whose subject hash does not match the file on disk, or a decode_counts validation fact off its designed value, stops the leg — the numbers are not cited until the discrepancy is resolved.

## Decompiler verification — typedef completeness and value-digest version deltas

Two verification methods for decompilation work around this family, carried in full in `references/decompiler-verification.md`:

- **Typedef completeness cross-check** — `monodis --typedef` row count matched against the admission scan's TypeDef count proves a decompilation dropped no type. Worked instance (Maji_Iki 0.551): 437 typedef rows (436 types + `<Module>`) matched the admission scan exactly, over an ILSpy recovery of 178 files / 218,363 lines.
- **Value-digest version-delta method** — version deltas are established by TypeDef/line census + serialized-value digest equality, never argued from file sizes. Worked instance (CENSUS-0551): the four 0.551 `SexPoseData` assets are digest-identical pose-for-pose to 0.470, alongside the class-count deltas (TypeDefs 297 → 437, Sprite 5,201 → 5,544, Texture2D 299 → 446, all objects 21,356 → 20,651).

## `decode_packed_il2cpp_metadata`

Packed IL2CPP metadata decode (miHoYo packing class): locates the format's descriptor struct in the GameAssembly PE by signature and self-validation - no build-specific offsets are embedded - derives every table's location and size from the descriptor, undoes the per-record-class transforms (seeded-XOR string keystream, per-index image and assembly keystreams, plain method records), and writes decoded.json (image, assembly, and method tables with token-to-name resolution) plus manifest.json (input hashes, the recovered descriptor directory, counts, validation outcomes) under output_dir. Every structural identity the format guarantees is checked before any output is written; a file that violates one - a corrupted descriptor or blob included - is refused by name with no partial output. The 44-byte assembly source's per-field constants are not enumerated in the recovered specification, so its records are emitted at the post-keystream stage and the gap is named in the evidence.

- Provider: `managed` · class: `observe` ·
  profile packs: `managed` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `global_metadata` | string | yes | The MHY-headed global metadata blob (global-metadata.dat). |
| `output_dir` | string | yes | Directory under a configured target root that receives decoded.json and manifest.json. |
| `startup_metadata` | string | yes | The startup metadata file (startup-metadata.dat). |
| `target` | string | yes | GameAssembly PE carrying the format's descriptor struct. |

Worked example (from the tool's probe/eval fixtures):

```json
decode_packed_il2cpp_metadata({
  "global_metadata": "@ref:packed-il2cpp/global-metadata.dat",
  "output_dir": "@work:packed-out",
  "startup_metadata": "@ref:packed-il2cpp/startup-metadata.dat",
  "target": "@ref:packed-il2cpp/GameAssembly.dll"
})
```

Suite eval call args (managed suite, decode_packed_il2cpp_metadata__synthetic-instance, RUN 2026-12-19): the synthetic MHY instance — descriptor at RVA 0x1000, string blob at global offset 4096, method table 90 B at 8192, 2 images / 2 assemblies / 3 methods / 2 pairs — forward-encoded exactly as the fathom module's own synthetic-fixture unit test builds it. NOTE: this tool is the subject of the pre-existing lane skill `ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata`, a different artefact (the packing-class deep record); this folded skill cross-references it and does not duplicate it.

### Output and verification

Three findings plus two files under output_dir. findings[0] (descriptor) reproduces all 14 directory fields of the located descriptor (descriptor_rva 4096 on the fixture); findings[1] (decode_counts) reports images/assemblies/methods/pairs with the format's validation facts (pairs_first_dword_in_range, assembly_image_index_self, type_table_elements, type_partition_end); findings[2] (outputs) pins the written decoded.json by SHA-256 (d4936fba… on the fixture: images Zero.dll/One.dll, methods Alpha/Beta/GammaLongName resolved through the seeded-XOR string keystream). manifest.json records input hashes, the recovered descriptor directory, counts, and validation outcomes. Status is partial: unknowns holds exactly the assembly_b_field_semantics aspect (the 44-byte assembly record's per-field constants are not enumerated in the recovered specification). Class: observe — but it writes files, so treat it as a write for approval purposes.

Verify:
- Check findings[2]'s decoded.json SHA-256 against the bytes on disk — the decode is a pure function of the three inputs, so the hash is the result.
- Read decode_counts' validation facts, not just the counts: every identity fact must sit at its designed value before the decode is cited.
- Carry the status partial and the assembly_b_field_semantics unknown in any citation — the assembly record's field semantics are explicitly not recovered.
- Confirm manifest.json's input hashes match the three input files actually supplied.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_managed_assembly (this skill)`** — the stock .NET/ECMA-335 inventory (types, methods, P/Invoke, #US strings). A packed IL2CPP GameAssembly carries its metadata in the packed blobs this tool decodes; the stock inventory does not undo the packing.
- **`census_apple_target (apple pack)`** — censuses Apple formats (Mach-O, plist, keyed archives). A Windows PE GameAssembly is not an Apple target.

### Failure modes

- Corrupted image identity (one byte flipped in image record 0's assembly-index dword): whole-call artifact_integrity_mismatch naming image_assembly_identity, aborting BEFORE any output — no decoded.json, no manifest.json, no partial decode.
- Global blob without the MHY magic: unsupported_target 'packed_il2cpp: global metadata lacks the MHY magic' up front — no stock-IL2CPP fallback parse is attempted and nothing is written.
- Truncated global blob (1024 B, magic intact): every descriptor candidate fails the self-consistency extent checks → unsupported_target 'no descriptor candidate in the PE passed the format's self-validation'. A PE carrying no MHY descriptor refuses identically — a descriptor offset is never guessed.
- Missing global_metadata path: target_unavailable ('cannot be resolved') at target resolution, before any input is read.
- Omitting output_dir (all four arguments are required): invalid_request naming the argument — no default output location is invented.
- Generality limit, stated plainly: the positive proof exercises the synthetic instance only. The packing class's one proven real instance (the ZZZ seat build) is seat-held and not a fixture; the transform constants are that build's class constants and their generality beyond it is the tool's own stated hypothesis.

### Proof

Proof: fathom eval suite managed.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 15/15 PASS (primo mirror `evals/suites/managed.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-managed.json`). decode_packed_il2cpp_metadata 7/7 PASS: the synthetic MHY instance decodes byte-exact (decoded.json SHA-256 pinned), and the five refusal contracts — corrupted image identity, bad magic, truncated blob, descriptor-less PE, missing input / missing argument — each refuse by name with no output written..

---
## `inspect_managed_assembly`

.NET metadata inventory: identity, types, methods, P/Invoke, signature digests

- Provider: `managed` · class: `read` ·
  profile packs: `managed` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
inspect_managed_assembly({
  "target": "@ref:managed-pes/Mini.dll"
})
```

Suite eval call args (managed suite, inspect_managed_assembly__mini-assembly, RUN 2026-12-19): Mini.dll is a hand-crafted minimal ECMA-335 PE (gen_managed.py builds the BSJB root, #~ tables, and #Strings/#Blob/#GUID/#US heaps byte by byte) — Module 'Mini.dll', Assembly 'Mini' 1.2.3.4, AssemblyRef 'mscorlib', runtime string 'v4.0.30319'.

### Output and verification

Five findings on a managed PE: assembly (identity, version, module, runtime string, assembly refs, type refs, exact table_rows), types (each TypeDef resolved — Widget extends System.Object with field 'count' and methods Run/Jump; Gadget with field 'label' and method NativeCall), methods (owner, param counts 1/1/0, RVAs, SHA-256 signature digests over the signature blobs), pinvoke (the ImplMap: NativeCall -> mini_native_ping in mini_native.dll), and user_strings (the #US heap literals 'Hello' and 'FATHOM-MANAGED-MARKER', truncated false). Status is partial with exactly one unknown: cil_bodies — method bodies are not decoded at this stage. A PE with NO CLI header is a finding, not an error: findings[0] reports {format: PE, managed: false}, findings[1] is the NativeAOT marker screen (classified_native_aot with component-string and runtime-export evidence), and the unknown is managed_metadata. Read-class.

Verify:
- Carry the cil_bodies unknown: the inventory covers metadata tables, never method bodies — do not cite it as a decompilation.
- On a native PE, read managed:false plus the NativeAOT screen as the result; do not report the call as failed.
- Check signature digests and table_rows against the subject when the inventory feeds a reconstruction claim — they are the falsifiable part.

### Near-miss neighbours — when NOT to use this tool

- **`decode_packed_il2cpp_metadata (this skill)`** — decodes the packed (MHY) IL2CPP metadata class into decoded.json. A stock managed assembly's ECMA-335 tables are this tool; the packed class is that one — and a packed GameAssembly handed here yields no packed decode.
- **`census_apple_target (apple pack)`** — Apple-format census (Mach-O/plist/archives). A .NET PE is not an Apple target.

### Failure modes

- Missing target: target_unavailable naming the path ('cannot be resolved: No such file or directory') — no inventory is fabricated for a file never read.
- Non-PE input (plain text): unsupported_target 'not a PE file' — malformed metadata is unsupported_target by design in this provider, never a panic, and the text is not reported as a native or managed binary.
- Truncated PE (Mini.dll at 200 B, metadata root gone): unsupported_target 'not a parseable object file: …' — never a partial inventory from surviving headers.
- Missing or non-string target ({} or 42): invalid_request 'argument 'target' is required and must be a string' — the value is never coerced to a path and no default target is invented.

### Proof

Proof: fathom eval suite managed.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 15/15 PASS (primo mirror `evals/suites/managed.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-managed.json`). inspect_managed_assembly 7/7 PASS: the hand-crafted ECMA-335 inventory is exact (types, methods, signature digests, ImplMap, #US literals), the no-CLI-header native PE returns the managed:false + NativeAOT-screen finding, and missing / non-PE / truncated / malformed-argument inputs each refuse by name..

## Guardrails

- Preconditions: the managed target is staged as data, and for the packed IL2CPP verb every structural identity check passes before any output is written — decoded.json and manifest.json are written only on a fully checked decode.
- Forbidden: writing decode output from a partially checked instance; reporting a native PE as managed — the honest managed false finding (with the NativeAOT screen) is the result, not a failure to fix; recording a key or secret recovered from an assembly anywhere in the report (inventory facts only).
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the managed readings — the packed IL2CPP decode (decoded.json plus manifest.json, every structural identity checked) and the stock .NET assembly inventory (identity, types, methods, P/Invoke, signature digests, user strings), including the managed false finding for a native PE.
- Homes: the decode output directory named by the call; the inventory in the calling lane's record home.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: the decode's manifest identities reconcile against the source metadata before output stands; the inventory's counts quote the assembly's own ECMA-335 tables as returned.
- Failure output: the tool's refusal verbatim, naming the target it failed on
