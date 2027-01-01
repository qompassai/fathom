---
name: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-protected-unity
description: >-
  Work Unity's protected formats with fathom: inspect and decode miHoYo mhy1
  (.blk) containers by either decoder route, census MPAB1/MPSC1 protected
  bundles without ever decrypting them, invert the vendor-protected IL2CPP
  metadata repack, and extract a *_Data directory's media objects with their
  per-class dispositions. Covers 6 fathom tools, each with a full section
  (call shape, worked example, verification, near-miss neighbours, failure
  modes). Use when a Unity title ships protected artefacts — an mhy1 .blk
  container to inspect or decode, an MPAB1/MPSC1 protected bundle to census, a
  repacked IL2CPP metadata file to invert — or a *_Data directory's media
  objects must be extracted with verbatim/disposition discipline. Trigger
  keywords: decode_mhy1_container, decode_mhy1_payload,
  decode_protected_metadata, extract_unity_media_objects,
  inspect_mhy1_container, inspect_protected_bundle, mhy1, .blk, MPAB1, MPSC1,
  protected bundle, protected metadata, repacked metadata, media object
  extraction.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - decode_mhy1_container
    - decode_mhy1_payload
    - decode_protected_metadata
    - extract_unity_media_objects
    - inspect_mhy1_container
    - inspect_protected_bundle
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom protected Unity — mhy1 containers, protected bundles, protected metadata, media extraction

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The protection family, and its discipline is the point: inspection never decrypts, a missing key is stated and never guessed, a decode that fails a fit stage writes no partial output, and every block or object is accounted — decoded with its hash, or failed with its named reason. Two mhy1 decode routes exist because decoder provenance matters: `decode_mhy1_container` goes through the operator-configured ooz decoder, `decode_mhy1_payload` decodes in-process with the estate Kraken decoder and consults nothing external. Honesty note, stated once for the whole skill: in the RUN games-remainder suite, extract_unity_media_objects is proven happy-path on the harvested data directory, while the mhy1 trio, inspect_protected_bundle, and decode_protected_metadata are CONTRACT-ONLY — no .blk, MPAB1/MPSC1, or repacked-metadata fixture exists, so the run proved their refusal contracts and this skill claims nothing more for them.

## The workflow — how the family composes

1. **Inspect before decode, always.** `inspect_mhy1_container` on a .blk (header facts after the mhynewec transform; the full bundle index when an Oodle decoder is configured — read blocks_match_payload and payload_accounting_note before believing the arithmetic) and `inspect_protected_bundle` on an .pab/.pscn (header, extents and hashes, encryption indicators, sidecar-manifest join). A target of the wrong family refuses by name — the refusal names what the file is not.
2. **Protected-bundle discipline:** `inspect_protected_bundle` never decrypts. Encryption indicators are indicators, not keys; a missing key is stated per file, never guessed, brute-forced, or borrowed from another title. There is no protected-bundle decode verb in this family — the census is the deliverable until a key is supplied through a route that names it.
3. **mhy1 decode — choose the route by provenance:** `decode_mhy1_payload` (estate Kraken, in-process, nothing external consulted) is the default; `decode_mhy1_container` when the operator-configured ooz decoder is the provenance of record. Either way: entries reassembled from the uncompressed space, verified against index sizes, SHA-256 hashed, and every block accounted — decoded with its hash or failed with its named reason.
4. **`decode_protected_metadata`** for a repacked IL2CPP metadata file: the fit proceeds stage by stage from in-file anchors (literal chain, heap anchors, ECMA token series); any stage failure refuses by name with NO partial output — check the output directory is empty of reconstruction before reporting. On success, read the manifest's recovered / synthesized / refused lists before using the reconstructed v29 file, and header-check it with `census_il2cpp_metadata` (Unity census skill). A standard, unprotected metadata file refuses here by design — it belongs to the census.
5. **`extract_unity_media_objects`** for a *_Data directory's media: AudioClip stream bytes verbatim (never decoded, never played), AnimationClip curve data as JSON documents, Texture2Ds as census-only entries — pixel work routes to `decode_unity_textures` (games extraction skill), clip decode to `extract_unity_audio_clips`. Reconcile the manifest against `census_unity_media_objects` (games census skill) and read its coverage block, not just its status.

## `decode_mhy1_container`

Decode one miHoYo mhy1 block container (.blk, Zenless Zone Zero) end to end:              every sub-container's payload blocks are descrambled and decompressed              (Oodle family via the configured ooz decoder), entries are reassembled              from the uncompressed space, verified against their index sizes and              SHA-256 hashed; blocks that cannot decode are reported by name with              their reason

- Provider: `unity` · class: `read` ·
  profile packs: `games` (and `full`)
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
decode_mhy1_container({
  "target": "<mhy1 .blk container under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in. CONTRACT EVAL: no MHY1 .blk fixture exists, so the graded contract is the probed refusal — `unsupported_target`, 'mhy1 tools expect a .blk target'. The end-to-end decode happy path is NOT proven by this run and is not claimed here.

### Output and verification

One miHoYo mhy1 block container (.blk) decoded end to end: every sub-container's payload blocks are descrambled and decompressed (Oodle family via the configured ooz decoder), entries are reassembled from the uncompressed space, verified against their index sizes and SHA-256 hashed; blocks that cannot decode are reported by name with their reason. Every block is accounted in the document — decoded with its hash, or failed with its named reason.

Verify:
- Reconcile every block in the document: decoded-with-hash or failed-with-reason — a block absent from the accounting is a defect, not a skip.
- Check reassembled entries against their index sizes before trusting the SHA-256s as content identity.
- Name the decoder route (configured ooz) in any record — it is part of the result's provenance.

### Near-miss neighbours — when NOT to use this tool

- **`decode_mhy1_payload (this skill)`** — the same container decoded in-process by the estate Kraken decoder, no external decoder configured or consulted. Choose by decoder provenance: configured ooz here, estate Kraken there.
- **`inspect_mhy1_container (this skill)`** — the read-only header + bundle-index census. Inspect first; decode when entries are the deliverable.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no .blk fixture exists, so only the .blk-target refusal (`unsupported_target`) is proven. The decode output above is the contract, not run evidence.
- Blocks that cannot decode are reported by name with their reason — never silently dropped from the document.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). decode_mhy1_container 4/4 PASS: the .blk-target refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no MHY1 .blk fixture exists, so no container was decoded in the run — the happy path is unproven and this skill does not claim it.

---
## `decode_mhy1_payload`

Decode one miHoYo mhy1 block container (.blk, Zenless Zone Zero) end to end with the estate Kraken decoder: every sub-container's payload blocks are descrambled and decompressed in-process (Oodle Kraken; no external decoder is configured or consulted), entries are reassembled from the uncompressed space, verified against their index sizes and SHA-256 hashed; every block is accounted in the document — decoded with its hash, or failed with its named reason

- Provider: `unity` · class: `read` ·
  profile packs: `games` (and `full`)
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
decode_mhy1_payload({
  "target": "<mhy1 .blk container under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in. CONTRACT EVAL: no MHY1 .blk fixture exists, so the graded contract is the probed refusal — `unsupported_target`, 'mhy1 tools expect a .blk target'. The end-to-end decode happy path is NOT proven by this run and is not claimed here.

### Output and verification

One miHoYo mhy1 block container (.blk) decoded end to end with the estate Kraken decoder: every sub-container's payload blocks are descrambled and decompressed in-process (Oodle Kraken; no external decoder is configured or consulted), entries are reassembled from the uncompressed space, verified against their index sizes and SHA-256 hashed; every block is accounted in the document — decoded with its hash, or failed with its named reason.

Verify:
- Reconcile every block in the document: decoded-with-hash or failed-with-reason.
- Check reassembled entries against their index sizes before citing their hashes.
- Record that the decode was in-process (estate Kraken) — no external decoder's output may be attributed to this tool.

### Near-miss neighbours — when NOT to use this tool

- **`decode_mhy1_container (this skill)`** — the same decode through the operator-configured ooz decoder. Choose by decoder provenance: estate Kraken in-process here, configured ooz there.
- **`inspect_mhy1_container (this skill)`** — the read-only header + bundle-index census of the same container. Inspect first.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no .blk fixture exists, so only the .blk-target refusal (`unsupported_target`) is proven. The decode output above is the contract, not run evidence.
- Blocks that cannot decode are reported by name with their reason — never silently dropped from the document.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). decode_mhy1_payload 4/4 PASS: the .blk-target refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no MHY1 .blk fixture exists, so no container was decoded in the run — the happy path is unproven and this skill does not claim it.

---
## `decode_protected_metadata`

Invert the vendor-protected IL2CPP metadata repack characterised by the Hypnosis2 metadata rung: fits the repack's head size and counter-XOR phases from in-file anchors (the string-literal chain, the heap anchor strings, the ECMA token series), derives every section count from the plaintext typedef table, undoes the 36-byte method repack, and writes the reconstructed standard v29 global-metadata.dat plus a manifest of what was recovered, synthesized and refused. No GameAssembly-side input is needed. A file that fails any stage — including a standard, unprotected metadata file — is refused by name with no partial output

- Provider: `unity` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
decode_protected_metadata({
  "output_dir": "<output dir under a target root>",
  "target": "<vendor-protected (repacked) IL2CPP metadata file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in with an output_dir. CONTRACT EVAL: no protected (repacked) metadata fixture exists, so the graded contract is the probed stage refusal — `invalid_request`, "no fit at stage 'literal chain': the file does not carry this repack family's anchors there" — with no partial output. The reconstruction happy path is NOT proven by this run and is not claimed here.

### Output and verification

The vendor-protected IL2CPP metadata repack (characterised by the Hypnosis2 metadata rung) inverted: the repack's head size and counter-XOR phases are fitted from in-file anchors (the string-literal chain, the heap anchor strings, the ECMA token series), every section count is derived from the plaintext typedef table, the 36-byte method repack is undone, and the reconstructed standard v29 global-metadata.dat is written to the output directory plus a manifest of what was recovered, synthesized, and refused. No GameAssembly-side input is needed.

Verify:
- Read the manifest's three lists — recovered, synthesized, refused — before using the reconstructed file: synthesized sections are constructions, not recovered bytes.
- Confirm the output is a standard v29 metadata file (census_il2cpp_metadata can header-check it) before feeding it to downstream IL2CPP tooling.
- A stage refusal means no output: check the output directory holds no partial reconstruction before reporting the attempt.

### Near-miss neighbours — when NOT to use this tool

- **`census_il2cpp_metadata (Unity census skill)`** — header census of a STANDARD metadata file. A repacked file refuses there and routes here; a standard file refuses here (it carries no repack anchors) and routes there.
- **`decode_mhy1_container / decode_mhy1_payload (this skill)`** — miHoYo block-container decodes. Protected IL2CPP metadata inversion is this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no repacked-metadata fixture exists, so only the stage refusal contract is proven. The reconstruction output above is the contract, not run evidence.
- A file that fails any fit stage — including a standard, unprotected metadata file — is refused by name with NO partial output: the output directory is left without a reconstruction.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). decode_protected_metadata 4/4 PASS: the stage refusal contract ('literal chain' fit failure, no partial output), the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no protected (repacked) IL2CPP metadata fixture exists, so no metadata was reconstructed in the run — the happy path is unproven and this skill does not claim it.

---
## `extract_unity_media_objects`

Extract the media payloads of a Unity *_Data directory into an output directory under a target root, with a manifest: AudioClip stream bytes written verbatim as files (sniffed container extension; never decoded, never played), AnimationClip curve data written as JSON documents, and Texture2Ds recorded as census-only entries (pixel extraction is decode_unity_textures' surface). Every outcome is a manifest entry

- Provider: `unity` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_unity_media_objects({
  "output_dir": "<output dir under a target root>",
  "target": "<Unity *_Data dir under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the harvested Fixture_Data directory with an output_dir — the call succeeds with status `complete`, findings kind `unity_media_extract`, coverage examined 2 / total 2 (exhaustive false, as probed). This is a real happy-path proof, not a contract eval.

### Output and verification

The media payloads of a Unity *_Data directory extracted into the output directory, with a manifest: AudioClip stream bytes written verbatim as files (sniffed container extension; never decoded, never played), AnimationClip curve data written as JSON documents, and Texture2Ds recorded as census-only entries (pixel extraction is decode_unity_textures' surface). Every outcome is a manifest entry.

Verify:
- Reconcile the manifest against census_unity_media_objects' totals for the same directory — every media object has exactly one entry.
- Texture2D entries are census-only records: no pixel file exists for them from this verb, and none may be claimed.
- AudioClip files are verbatim stream bytes — check the sniffed extension and size, and never describe them as decoded audio.

### Near-miss neighbours — when NOT to use this tool

- **`census_unity_media_objects (games census skill)`** — counts and locates the same media population without writing. Census first; extract when files are the deliverable.
- **`decode_unity_textures (games extraction skill)`** — Texture2D pixels as per-mip .rgba. This tool records textures census-only by design.
- **`extract_unity_audio_clips (games extraction skill)`** — AudioClips with FSB5 census and per-subsound WAV decode. This tool writes the clips' stream bytes verbatim, undecided and undecoded.

### Failure modes

- The target must be a *_Data DIRECTORY: handed a file, the call refuses `invalid_request` ('target … is not a directory') and writes nothing.
- Coverage as probed is exhaustive:false even on a complete run — read the coverage block, not just the status, before claiming the directory was fully carried.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_unity_media_objects 4/4 PASS: the happy-path extraction of the harvested data directory (status complete, unity_media_extract finding, coverage examined 2/total 2), the file-target refusal, the missing-target refusal, and the malformed-args refusal.

---
## `inspect_mhy1_container`

Census one miHoYo mhy1 block container (.blk, Zenless Zone Zero): the header facts after the mhynewec header transform, and — when an Oodle decoder is configured — the full bundle index of every sub-container in the file (entry names, flags, payload offsets and sizes, the trailing block records, and the block/entry/payload arithmetic; blocks_match_payload accounts every sub-container's declared blocks against the file's payload bytes, and is null — refused, with the reason in payload_accounting_note — when a sub-container's index cannot be read)

- Provider: `unity` · class: `read` ·
  profile packs: `games` (and `full`)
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
inspect_mhy1_container({
  "target": "<mhy1 .blk container under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in. CONTRACT EVAL: no MHY1 .blk fixture exists, so the graded contract is the probed refusal — `unsupported_target`, 'mhy1 tools expect a .blk target'. The bundle-index happy path is NOT proven by this run and is not claimed here.

### Output and verification

Read-only census of one miHoYo mhy1 block container (.blk, Zenless Zone Zero): the header facts after the mhynewec header transform, and — when an Oodle decoder is configured — the full bundle index of every sub-container (entry names, flags, payload offsets and sizes, the trailing block records, and the block/entry/payload arithmetic; blocks_match_payload accounts every sub-container's declared blocks against the file's payload bytes, and is null — refused, with the reason in payload_accounting_note — when a sub-container's index cannot be read). Nothing is decoded or written.

Verify:
- Check blocks_match_payload and the payload_accounting_note: a null accounting with its named reason is a bounded claim, not a passed check.
- State whether an Oodle decoder was configured when citing index facts — without one, only the header facts are read.
- This census decodes nothing: index offsets are claims the decode verbs are later checked against.

### Near-miss neighbours — when NOT to use this tool

- **`decode_mhy1_container (this skill)`** — decodes the same container end to end through the configured ooz decoder. The read-only index census is this tool; inspect first.
- **`decode_mhy1_payload (this skill)`** — the in-process estate-Kraken decode of the same container. Inspection is this tool.
- **`inspect_protected_bundle (this skill)`** — the MPAB1/MPSC1 protected-bundle census — a different protection family. mhy1 .blk containers are this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no .blk fixture exists, so only the .blk-target refusal (`unsupported_target`) is proven. The index output above is the contract, not run evidence.
- A sub-container whose index cannot be read yields blocks_match_payload null with the reason in payload_accounting_note — never an assumed match.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_mhy1_container 4/4 PASS: the .blk-target refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no MHY1 .blk fixture exists, so no bundle index was produced in the run — the happy path is unproven and this skill does not claim it.

---
## `inspect_protected_bundle`

Unity protected-bundle census (MPAB1 .pab, MPSC1 .pscn): header fields, body/payload extents and hashes, encryption indicators (entropy, chi-square, block alignment, repeated-block scan), the MPSC1 embedded UnityFS node directory, and the join against the sidecar manifests. No decryption is attempted; a missing key is stated per file, never guessed

- Provider: `unity` · class: `read` ·
  profile packs: `games` (and `full`)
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
inspect_protected_bundle({
  "target": "<MPAB1 .pab or MPSC1 .pscn file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in. CONTRACT EVAL: no MPAB1/MPSC1 fixture exists, so the graded contract is the probed magic refusal — `unsupported_target`, 'not an MPAB1/MPSC1 file (magic 706c61696e)'. The protected-bundle census happy path is NOT proven by this run and is not claimed here.

### Output and verification

Unity protected-bundle census (MPAB1 .pab, MPSC1 .pscn): header fields, body/payload extents and hashes, encryption indicators (entropy, chi-square, block alignment, repeated-block scan), the MPSC1 embedded UnityFS node directory, and the join against the sidecar manifests. No decryption is attempted; a missing key is stated per file, never guessed.

Verify:
- Cite encryption indicators as indicators — entropy and chi-square suggest encryption; they are not a decryption and not a key.
- Check the sidecar-manifest join per file: a missing key is stated, and an unjoined file is a named gap, not an assumed match.
- Body/payload hashes are census facts about the protected bytes, not about any plaintext.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_unity_bundle (games census skill)`** — a plain UnityFS bundle's layout census. Protected MPAB1/MPSC1 wrappers are this tool; the MPSC1's embedded UnityFS directory is reported here, not re-inspected there.
- **`inspect_mhy1_container (this skill)`** — the miHoYo mhy1 .blk census — a different protection family. MPAB1/MPSC1 files are this tool.
- **`decode_protected_metadata (this skill)`** — inverts protected IL2CPP *metadata*. Protected *bundles* are censused here and are never decrypted by any tool in this skill.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no MPAB1/MPSC1 fixture exists, so only the magic refusal (`unsupported_target`, naming the seen magic) is proven. The census output above is the contract, not run evidence.
- No decryption is attempted, ever: a missing key is stated per file, never guessed, brute-forced, or borrowed from another title.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_protected_bundle 4/4 PASS: the magic refusal contract (naming the foreign magic), the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no MPAB1/MPSC1 fixture exists, so no protected bundle was censused in the run — the happy path is unproven and this skill does not claim it.

## Guardrails

- Preconditions: the protected Unity artefact is in hand in the form the chosen tool reads (mhy1 .blk container, MPAB1/MPSC1 bundle, repacked metadata file, or *_Data directory).
- Forbidden: decrypting a protected bundle — the MPAB1/MPSC1 census never decrypts; treating the two mhy1 decoder routes as interchangeable without the route the task names; dropping a media object whose disposition is not verbatim extraction — every object lands with its per-class disposition named.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: inverting a repack class not yet recovered, or extracting beyond the named-gap authorization, stays an Owner / programme act.

## Outputs

- Artefacts: the mhy1 container inspection and decode (by the named route), the protected-bundle census, the inverted protected metadata, and the *_Data media-object extraction with per-class dispositions.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: decode routes are verified against the container's own identities; extraction accounts for every media object with its disposition, none silently skipped.
- Failure output: the tool's refusal verbatim, naming the target it failed on
