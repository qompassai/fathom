---
name: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-unreal-assets
description: >-
  Extract Unreal Engine assets with fathom's write-side Unreal tools:
  BLAKE3-verified IoStore chunk payloads, the deterministic cooked-values
  document, frozen torogao-motion-clip/2 spec conversions, SHA-1-verified pak
  payloads, and the AES-256 key-candidate hunt that reports fingerprints and
  only pak-verified keys. Covers 5 fathom tools, each with a full section
  (call shape, worked example, verification, near-miss neighbours, failure
  modes). Use when assets must come out of an Unreal title — chunk payloads
  from an IoStore container, cooked values as one JSON document, cooked assets
  converted to frozen spec documents, verified payloads from a pak — or
  AES-256 key candidates must be hunted in a binary and verified against a
  pak. Trigger keywords: convert_unreal_cooked_spec, extract_iostore_chunks,
  extract_unreal_cooked_values, extract_unreal_pak, scan_key_candidates,
  IoStore chunks, cooked values, cooked spec, pak extraction, AES key
  candidates, key hunt.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - convert_unreal_cooked_spec
    - extract_iostore_chunks
    - extract_unreal_cooked_values
    - extract_unreal_pak
    - scan_key_candidates
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Unreal extraction — IoStore chunks, cooked values, cooked specs, pak payloads, key candidates

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The Unreal write side. Every verb lands files under a target root and answers with a manifest in which every item is accounted — written only after its hash gate, or recorded with the reason it was not written (decoder_unavailable, parse_refused, unsupported compression, encrypted without an operator key). The census skill runs first: its chunk directory, package maps, and verified pak index are what these manifests reconcile against. Honesty note, stated once for the whole skill: in the RUN games-remainder suite, scan_key_candidates is proven happy-path (a real hunt over a staged binary), while the three IoStore verbs and extract_unreal_pak are CONTRACT-ONLY — no .utoc/.ucas or .pak fixture exists, so the run proved their refusal contracts and this skill claims nothing more for them.

## The workflow — how the family composes

1. **Census first** (sibling census skill): `inspect_iostore_container` for the chunk directory, `census_zen_package` for the packages, `inspect_unreal_pak` for the pak's verified index. Extraction over an uncensused container has nothing to verify against.
2. **IoStore flow — chunks, then values, then specs:** `extract_iostore_chunks` on the .utoc (its paired .ucas supplies the bytes; every chunk BLAKE3-verified against its TOC meta hash before writing; Oodle blocks need the operator-configured ooz decoder or are recorded `decoder_unavailable`; `chunk_ids` selects a subset) → `extract_unreal_cooked_values` for the one deterministic cooked-values.json (values claimed only where layouts close exactly; the rest recorded unavailable / `parse_refused`) → `convert_unreal_cooked_spec` for the frozen torogao-motion-clip/2 documents (CurveFloat schema-free; MovieScene with a supplied .usmap; read the manifest's non-conversion census and its measured quantisation error).
3. **Encrypted IoStore containers** are recorded, never decrypted, unless the operator supplies the AES-256 key at run time (config key or env var) — the key is never recorded, only its operator-supplied provenance.
4. **Pak flow:** `extract_unreal_pak` writes entries only after their stored bytes SHA-1-verify against the data-area header; Zlib inflates; other compression is recorded, never written; encrypted entries write only when the supplied `encryption_key` decrypts them through the same SHA-1 gate.
5. **`scan_key_candidates`** when a pak's key is unknown: entropy candidates ranked by AES S-box proximity, reported as SHA-256 fingerprints — NEVER key bytes. With `pak_target`, only a candidate that actually decrypts the pak is reported VERIFIED; an unverified candidate is a lead, not a key, and must never be presented as one.

## `convert_unreal_cooked_spec`

Convert one Unreal IoStore container's decoded cooked assets into frozen estate spec documents (torogao-motion-clip/2) under an output directory, plus a manifest.json censusing every export it did not convert and why. The schema-free leg converts CurveFloat exports from their FRichCurve keys (quantised onto a 1000/1 frame grid, the run's maximum quantisation error measured into the manifest; a frame collision refuses the curve). With an operator-supplied .usmap schema (optional `schema` path, optional `class_overrides` map of export name to schema class), MovieScene exports assemble into sequence clips at their own TickResolution: float channels, nine-axis 3D transform sections sampled into joint TRS channels with Rotator components composed to quaternions, skeletal-animation / audio / camera-cut tracks as exposure columns, and event sections whose shape is recognised. Every document is canonical JSON frozen by SHA-256 over its canonical bytes, so converting the same container twice yields byte- identical output; truncated or corrupt exports refuse by name, never a partial silent spec. Native-serialised payloads (meshes, AnimSequence data, textures, sounds, morph targets, bytecode) are censused in the manifest as not-in-tranche, not converted

- Provider: `unreal` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `class_overrides` | object | no | Optional map of export name to schema class name, taking precedence over export-map and name-prefix class resolution |
| `output_dir` | string | yes | Output directory under a configured target root |
| `schema` | string | no | Optional .usmap schema path under a configured target root; enables MovieScene sequence conversion |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
convert_unreal_cooked_spec({
  "output_dir": "<output dir under a target root>",
  "target": "<one Unreal IoStore .utoc file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in with an output_dir. CONTRACT EVAL: no IoStore fixture exists, so the graded contract is the probed refusal — `unsupported_target`, 'IoStore tools expect a .utoc target'. The spec-conversion happy path is NOT proven by this run and is not claimed here.

### Output and verification

One Unreal IoStore container's decoded cooked assets converted into frozen estate spec documents (torogao-motion-clip/2) under the output directory, plus a manifest.json censusing every export it did not convert and why. The schema-free leg converts CurveFloat exports from their FRichCurve keys (quantised onto a 1000/1 frame grid, the run's maximum quantisation error measured into the manifest; a frame collision refuses the curve). With an operator-supplied .usmap schema (optional `schema`, optional `class_overrides`), MovieScene exports assemble into sequence clips at their own TickResolution (float channels; nine-axis 3D transform sections sampled).

Verify:
- Read manifest.json's non-conversion census: every unconverted export is named with its reason — the converted set alone is not the result.
- Cite the manifest's maximum quantisation error with any CurveFloat-derived clip; the grid is 1000/1 and the error is measured, not assumed zero.
- A frame collision refuses the curve — check refusals before treating the spec set as the container's motion content.

### Near-miss neighbours — when NOT to use this tool

- **`extract_unreal_cooked_values (this skill)`** — the cooked-values.json document the conversion leg consumes conceptually. Frozen spec documents are this tool.
- **`extract_iostore_chunks (this skill)`** — raw chunk payloads. Spec conversion is this tool.
- **`spec_record (core pack)`** — writes fathom-spec/1 documents from cubism census envelopes. torogao-motion-clip/2 conversion from Unreal cooked assets is this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no IoStore fixture exists, so only the .utoc-target refusal (`unsupported_target`) is proven. The conversion output above is the contract, not run evidence.
- A frame collision on the quantisation grid refuses the curve by name — never merged or jittered into place.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). convert_unreal_cooked_spec 4/4 PASS: the .utoc-target refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no IoStore fixture exists, so no cooked asset was converted in the run — the happy path is unproven and this skill does not claim it.

---
## `extract_iostore_chunks`

Extract chunk payloads from one Unreal IoStore container (TOC version 8; the .utoc target's paired .ucas) into an output directory under a target root, with a manifest: every chunk is BLAKE3-verified against its TOC meta hash before it is written; stored, Zlib, Gzip, and LZ4 blocks decode natively; Oodle blocks decode through the operator-configured ooz decoder (ooz_decoder) and are recorded decoder_unavailable without one; encrypted containers are recorded, never decrypted, unless the operator supplies the AES-256 key at run time (iostore_aes_key_hex config key or the FATHOM_IOSTORE_AES_KEY_HEX env var; the key is never recorded, only its operator-supplied provenance). chunk_ids optionally restricts the run to the named chunks

- Provider: `unreal` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `chunk_ids` | array | no | Optional chunk ids (24 hex digits) to extract; absent extracts every chunk |
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_iostore_chunks({
  "output_dir": "<output dir under a target root>",
  "target": "<one Unreal IoStore .utoc file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in with an output_dir. CONTRACT EVAL: no IoStore .utoc/.ucas fixture exists, so the graded contract is the probed refusal — `unsupported_target`, 'IoStore tools expect a .utoc target'. The chunk-extraction happy path is NOT proven by this run and is not claimed here.

### Output and verification

Chunk payloads from one Unreal IoStore container (TOC version 8; the .utoc target's paired .ucas) extracted into the output directory, with a manifest: every chunk is BLAKE3-verified against its TOC meta hash before it is written; stored, Zlib, Gzip, and LZ4 blocks decode natively; Oodle blocks decode through the operator-configured ooz decoder and are recorded `decoder_unavailable` without one; encrypted containers are recorded, never decrypted, unless the operator supplies the AES-256 key at run time (iostore_aes_key_hex config key or the FATHOM_IOSTORE_AES_KEY_HEX env var — the key is never recorded, only its operator-supplied provenance). The optional `chunk_ids` argument selects a subset.

Verify:
- Read the manifest per chunk: written only after BLAKE3 verification; a hash-mismatched chunk is recorded, never written.
- Oodle chunks without a configured ooz decoder are `decoder_unavailable` — a disposition, not a decode to claim.
- For encrypted containers, cite only the key's operator-supplied provenance — the key itself is never in the record.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_iostore_container (Unreal census skill)`** — the read-only .utoc chunk-directory census. Inspect first; extract when payloads are the deliverable.
- **`extract_unreal_cooked_values (this skill)`** — interprets ExportBundleData chunks into one cooked-values.json. Raw chunk payloads are this tool.
- **`convert_unreal_cooked_spec (this skill)`** — converts decoded cooked assets into frozen spec documents. Chunk bytes are this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no .utoc fixture exists, so only the .utoc-target refusal (`unsupported_target`) is proven. The extraction output above is the contract, not run evidence.
- A chunk whose BLAKE3 does not match its TOC meta hash is never written.
- Encrypted containers are recorded, never decrypted, without an operator-supplied run-time key.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_iostore_chunks 4/4 PASS: the .utoc-target refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no IoStore fixture exists, so no chunk was extracted in the run — the happy path is unproven and this skill does not claim it.

---
## `extract_unreal_cooked_values`

Extract cooked values from one Unreal IoStore container's ExportBundleData chunks (Zen packages) into an output directory under a target root, as one deterministic cooked-values.json: package names and name batches, import maps and export maps with class / super / template indices resolved against the sibling global container's ScriptObjects chunk, and FRichCurve keys for CurveFloat exports. Every value is claimed only when its layout closes exactly; chunks that cannot be decoded (Oodle without a configured ooz decoder, encrypted containers, hash mismatches) are recorded unavailable and headers that do not close are recorded parse_refused — never guessed. Property-level CDO defaults are not decoded: the unversioned property schema (.usmap) is not shipped in the container. With an optional `schema` .usmap path (such as one recovered by recover_zen_schema) and optional `class_overrides`, each export's unversioned property stream is additionally decoded against the schema and attached to its row; a payload that disagrees is a named decode_refusal, and the schema-less run is byte-identical

- Provider: `unreal` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `class_overrides` | object | no | Optional map of export name to schema class name, taking precedence over ScriptObjects and name-prefix class resolution |
| `output_dir` | string | yes | Output directory under a configured target root |
| `schema` | string | no | Optional .usmap schema path under a configured target root; enables unversioned-stream decoding of export payloads |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_unreal_cooked_values({
  "output_dir": "<output dir under a target root>",
  "target": "<one Unreal IoStore .utoc file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in with an output_dir. CONTRACT EVAL: no IoStore fixture exists, so the graded contract is the probed refusal — `unsupported_target`, 'IoStore tools expect a .utoc target'. The cooked-values happy path is NOT proven by this run and is not claimed here.

### Output and verification

Cooked values from one Unreal IoStore container's ExportBundleData chunks (Zen packages), extracted into the output directory as one deterministic cooked-values.json: package names and name batches, import maps and export maps with class / super / template indices resolved against the sibling global container's ScriptObjects chunk, and FRichCurve keys for CurveFloat exports. Every value is claimed only when its layout closes exactly; the optional `schema` (.usmap) and `class_overrides` arguments steer schema decoding. Property-level CDO defaults are out of scope.

Verify:
- A value exists in cooked-values.json only when its layout closed exactly — check the unavailable / parse_refused records for everything else before citing coverage.
- Index resolutions cite the sibling global container's ScriptObjects chunk: if that chunk was unavailable, the affected values are recorded unavailable, not resolved by guesswork.
- Deterministic output: the same container must yield the same cooked-values.json bytes; a divergence is a defect.

### Near-miss neighbours — when NOT to use this tool

- **`extract_iostore_chunks (this skill)`** — raw chunk payloads, BLAKE3-verified. Interpreted cooked values are this tool.
- **`convert_unreal_cooked_spec (this skill)`** — converts decoded cooked assets into frozen torogao-motion-clip/2 spec documents. The values document is this tool; the spec conversion is that one.
- **`census_zen_package (Unreal census skill)`** — one Zen package's census through the shared export core. The whole container's cooked-values document is this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no IoStore fixture exists, so only the .utoc-target refusal (`unsupported_target`) is proven. The cooked-values output above is the contract, not run evidence.
- Chunks that cannot be decoded (Oodle without a configured ooz decoder, encrypted containers, hash mismatches) are recorded unavailable; headers that do not close are recorded `parse_refused` — never guessed.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_unreal_cooked_values 4/4 PASS: the .utoc-target refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no IoStore fixture exists, so no cooked values were extracted in the run — the happy path is unproven and this skill does not claim it.

---
## `extract_unreal_pak`

Extract a pak's verified payloads (versions 11 and 12) into an output directory under a target root, with a manifest: entries are written only after their stored bytes SHA-1-verify against the data-area header; Zlib entries are inflated; encrypted entries are written only when the optional encryption_key (hex or base64) decrypts them through the same SHA-1 gate; other compression methods (for example Oodle) are recorded, never written

- Provider: `unreal` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `encryption_key` | string | no | Optional pak encryption key: 64 hexadecimal characters (0x prefix accepted) or base64 for 32 bytes |
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_unreal_pak({
  "output_dir": "<output dir under a target root>",
  "target": "<one Unreal .pak file (v11/v12) under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in with an output_dir. CONTRACT EVAL: no Unreal .pak fixture exists, so the graded contract is the probed footer refusal — `unsupported_target`, 'file too small to carry a pak footer'. The verified-extraction happy path is NOT proven by this run and is not claimed here.

### Output and verification

A pak's verified payloads (versions 11 and 12) extracted into the output directory, with a manifest: entries are written only after their stored bytes SHA-1-verify against the data-area header; Zlib entries are inflated; encrypted entries are written only when the optional `encryption_key` (hex or base64) decrypts them through the same SHA-1 gate; other compression methods (for example Oodle) are recorded, never written.

Verify:
- Read the manifest per entry: written means SHA-1-verified first — an entry with no verification behind it must not exist in the output.
- Recorded-but-unwritten entries (unsupported compression, encrypted without a working key) are dispositions; reconcile them against inspect_unreal_pak's census.
- bytes written counts only verified entries.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_unreal_pak (Unreal census skill)`** — the read-only verified index census of the same pak. Inspect first; extract when payloads are the deliverable.
- **`extract_iostore_chunks (this skill)`** — IoStore .utoc/.ucas chunk extraction. Legacy .pak archives are this tool.
- **`extract_zip_archive (games extraction skill)`** — ZIP archives with CRC verification. Unreal paks are this tool — different container, different hash gate (SHA-1).

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no .pak fixture exists, so only the footer refusal (`unsupported_target`) is proven. The extraction output above is the contract, not run evidence.
- An entry whose stored bytes fail the SHA-1 gate is never written; unsupported compression methods are recorded, never written.
- Encrypted entries are written only when the supplied key decrypts them through the same SHA-1 gate — a key that does not verify yields no bytes.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_unreal_pak 4/4 PASS: the footer refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no Unreal .pak fixture exists, so no payload was extracted in the run — the happy path is unproven and this skill does not claim it.

---
## `scan_key_candidates`

Hunt AES-256 key candidates in a binary: sliding-window entropy candidates with false-positive filters, ranked with AES S-box proximity; with pak_target, candidates are verified against the pak and only a candidate that actually decrypts it is reported VERIFIED. Rows carry SHA-256 fingerprints, never key bytes

- Provider: `unreal` · class: `read` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `limit` | integer | no | Maximum candidate rows returned (default 32); verified rows always return |
| `pak_target` | string | no | Optional pak under a configured target root to verify candidates against |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
scan_key_candidates({
  "target": "<binary file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the known-ZIP fixture (625 bytes examined) — the call succeeds with status `partial`, findings kinds `key_hunt` + `entries`, coverage examined 625 / total 625 (exhaustive false, as probed). The wrong-format eval is an honest-answer contract: handed a text stand-in the tool still answers (39 bytes examined, mismatch recorded in findings) rather than refusing or fabricating. This is a real happy-path proof, not a contract eval.

### Output and verification

AES-256 key candidates hunted in a binary: sliding-window entropy candidates with false-positive filters, ranked with AES S-box proximity. With the optional `pak_target`, candidates are verified against the pak and only a candidate that actually decrypts it is reported VERIFIED. Rows carry SHA-256 fingerprints, never key bytes. The optional `limit` bounds the candidate rows returned.

Verify:
- Rows are fingerprints only: if any output appears to carry key bytes, that is a defect to stop on, not a result to use.
- A candidate is a candidate until pak verification: only a pak_target-verified row may be reported VERIFIED — entropy rank alone verifies nothing.
- Carry the `partial` status and non-exhaustive coverage: the hunt is a bounded scan, not a proof that no other candidate exists.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_unreal_pak / extract_unreal_pak (Unreal census / this skill)`** — consume an operator-supplied encryption_key. Hunting for candidate keys is this tool; using a known key is theirs.
- **`census_il2cpp_crypto (games pack, sibling lane)`** — the IL2CPP crypto census. AES key-candidate hunting for the Unreal pak world is this tool.

### Failure modes

- Key bytes are never emitted: rows carry SHA-256 fingerprints only — a workflow that needs the raw key from this tool's output is asking for something the tool deliberately does not produce.
- An unverified candidate reported as a working key is the failure this contract grades against: VERIFIED is reserved for pak_target decryption proof.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). scan_key_candidates 4/4 PASS: the happy-path hunt over the ZIP fixture (status partial, key_hunt + entries findings, 625 bytes examined), the honest-answer wrong-format contract, the missing-target refusal, and the malformed-args refusal.

## Guardrails

- Preconditions: the Unreal holding is in hand and the sibling census family has run first over it (IoStore container, pak, and cooked census) — extraction over an uncensused target has nothing to verify against.
- Forbidden: reporting a key candidate as a key — scan_key_candidates reports fingerprints and only pak-verified keys, and an unverified candidate is never used or recorded as a key; writing a payload that failed its verification (BLAKE3 for IoStore chunks, SHA-1 for pak payloads); inventing a tool, argument, or schema — call shapes come from the server's live registry.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the extracted Unreal artefacts — IoStore chunk payloads, the deterministic cooked-values JSON document, frozen torogao-motion-clip/2 spec conversions, and verified pak payloads — each with its manifest.
- Homes: the output directory under a configured target root named by the call; the original holding is never modified.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: every payload verifies before it is written (BLAKE3 chunk hashes, SHA-1 pak hashes); the cooked-values document is deterministic (the same input yields the same document); manifests account for extracted, refused, and not-carried outcomes.
- Failure output: the tool's refusal verbatim, naming the target it failed on
