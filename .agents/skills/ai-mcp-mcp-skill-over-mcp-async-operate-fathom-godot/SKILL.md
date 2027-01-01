---
name: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot
description: >-
  Operate fathom's Godot family: inventory a PCK archive with MD5
  cross-checks, extract its MD5-verified files, census the extracted project
  tree into estate-scene-spec/1 scenes, and read project saves, GST2 textures,
  and audio wrappers to typed documents, PNGs, and transcoded audio. Covers 6
  fathom tools with a full section each (call shape, worked example,
  verification, near-miss neighbours, failure modes): `census_godot_project`,
  `decode_godot_save`, `decode_godot_textures`, `extract_godot_pck`,
  `inspect_godot_pck`, `transcode_godot_audio`. Use when a Godot title must be
  worked with fathom — its PCK inventoried or extracted, its project tree
  censused, or its saves, textures, or audio wrappers decoded — as individual
  legs or as the pack-to-project flow. Trigger keywords: census_godot_project,
  decode_godot_save, decode_godot_textures, extract_godot_pck,
  inspect_godot_pck, transcode_godot_audio, Godot PCK, GDPC, project.godot,
  estate-scene-spec, .ctex, oggvorbisstr, Godot save decode.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_godot_project
    - decode_godot_save
    - decode_godot_textures
    - extract_godot_pck
    - inspect_godot_pck
    - transcode_godot_audio
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Godot — PCK inventory and extraction, project census, saves, textures, audio

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The Godot family is a pipeline in miniature: pack → extract → census → decode. `inspect_godot_pck` inventories the archive (encrypted, sparse, and unreadable entries are explicit unknowns, not silent gaps); `extract_godot_pck` lands only MD5-verified entries, paths confined to the output directory; `census_godot_project` censuses the extracted tree — the exact directory form the extractor produces — into coverage-ledgers and estate-scene-spec/1 scenes; and the three decode verbs read what the project holds (saves and resources to typed JSON, .ctex textures to PNG, audio wrappers to Ogg/WAV). Nothing in the family executes project code. The end-to-end composition lives in `ai-mcp-mcp-skill-over-mcp-async-run-godot-pipeline`; this skill is the per-tool operating record it chains. Honesty note: in the RUN games-remainder suite, census_godot_project, decode_godot_save, and transcode_godot_audio are proven happy-path and decode_godot_textures is proven as an honest-zero accounting, while the two PCK verbs are CONTRACT-ONLY — no GDPC fixture exists, so the run proved their magic-refusal contracts and this skill claims nothing more for them.

## The workflow — how the family composes

1. **`inspect_godot_pck` first** on the .pck: header, directory entries with content hashes and MD5 cross-checks; encrypted / sparse / unreadable entries are explicit unknowns. With the 64-hex `encryption_key`, encrypted directories and entries are decrypted and verified; without it they stay unknowns — never inferred. A file without GDPC magic refuses `unsupported_target`.
2. **`extract_godot_pck`** into a fresh output directory under a root: every entry MD5-verified before it is written (a mismatch is refused, zero bytes), paths confined to the output directory; `entry` extracts a single named entry; encrypted entries only with the key; removal / delta / sparse entries carry no content by design. The extracted tree is the census's input — do not edit it between legs.
3. **`census_godot_project`** on the extracted tree: project.godot parsed, project.binary walked with the bounded ECFG reader (stops named at the first unsized value), every .tscn/.tres parsed with its ext_resource table resolved within the project, the script inventory (.gd sources from the optional `scripts_dir` overlay or in-tree; .gdc paired or unpaired, named as such), scenes emitted as estate-scene-spec/1. Every file accounted in the coverage ledger; nothing executed.
4. **Decode legs, by deliverable:** `decode_godot_save` for save/state files and resources as typed JSON documents (directory targets walk and account every file; objects decode as resource references, never instantiated); `decode_godot_textures` for .ctex/.scaledtex containers to PNG (manifest per texture — decoded with both hashes, or refused by name: truncated, lying dimensions, unknown/raw/Basis payload); `transcode_godot_audio` for .oggvorbisstr/.sample wrappers to Ogg/WAV (Ogg re-framed from the source packets, never re-encoded; IMA-ADPCM refused by name).

The composition skill `ai-mcp-mcp-skill-over-mcp-async-run-godot-pipeline` chains these legs end to end; this skill's sections are the per-tool contracts it verifies at each hand-off.

## `census_godot_project`

Census one extracted Godot project tree (the directory form extract_godot_pck produces): the project configuration surface (project.godot parsed; project.binary walked with a bounded ECFG Variant reader that stops named at the first unsized value), every .tscn/.tres text resource parsed to its node tree with script attachments and its ext_resource table resolved within the project, the script inventory (decompiled .gd sources from the optional scripts_dir overlay or in-tree, .gdc bytecode paired or unpaired), and every scene emitted in the estate-scene-spec/1 form for the torogao/lumen scene model. Every file is accounted in the coverage ledger; nothing is executed

- Provider: `godot` · class: `read` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `scene_spec_version` | integer | no | estate-scene-spec version to emit: 1 (default) or 2 (parentage by path with stated detachment, per-document script measures) |
| `scripts_dir` | string | no | Optional decompiled-source tree whose .gd files pair against the project's .gdc bytecode by project-relative path |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_godot_project({
  "target": "<extracted Godot project dir under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the godot-project fixture tree — the call succeeds with status `complete`. This is a real happy-path proof, not a contract eval. The optional `scripts_dir` overlay and `scene_spec_version` arguments were not exercised by the suite call.

### Output and verification

One extracted Godot project tree (the directory form extract_godot_pck produces) censused: the project configuration surface (project.godot parsed; project.binary walked with a bounded ECFG Variant reader that stops named at the first unsized value), every .tscn/.tres text resource parsed to its node tree with script attachments and its ext_resource table resolved within the project, the script inventory (decompiled .gd sources from the optional `scripts_dir` overlay or in-tree; .gdc bytecode paired or unpaired), and every scene emitted in the estate-scene-spec/1 form for the torogao/lumen scene model. Every file is accounted in the coverage ledger; nothing is executed.

Verify:
- Reconcile the coverage ledger: every file in the tree is accounted — a file absent from the ledger is a defect, not an oversight to waive.
- ext_resource resolutions are within-project claims: a reference resolving outside the project is a finding, not a resolution.
- Paired vs unpaired .gdc bytecode is reported per script — never describe an unpaired bytecode file as having a source.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_godot_pck (this skill)`** — the packed .pck archive's inventory. The extracted directory tree's census is this tool — the pipeline order is inspect → extract → census.
- **`decode_godot_save (this skill)`** — reads save/state files and resources to typed JSON documents. The whole project's structural census is this tool.
- **`ai-mcp-mcp-skill-over-mcp-async-run-godot-pipeline (composition skill)`** — the end-to-end Godot pipeline composition that chains this census with the PCK, texture, and audio legs — this skill's tools are its legs, not the composition.

### Failure modes

- The target must be an extracted Godot project DIRECTORY: handed a file, the call refuses `invalid_request` ('target must be an extracted Godot project directory').
- project.binary's ECFG walk stops named at the first unsized value — the stop is reported, and configuration past it is not guessed.
- Nothing in the project is executed: script facts come from parsing, never from running the game or its code.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_godot_project 4/4 PASS: the happy-path census of the godot-project fixture (status complete), the file-target refusal, the missing-target refusal, and the malformed-args refusal.

---
## `decode_godot_save`

Read Godot save/state files to typed JSON documents: JSON-lines saves (user://globals.save and user://<name>.save, plus the hex-encoded JSON export form), game-data JSON, ConfigFile text (.cfg and project.godot), .tres text resources (Variant text values typed: scalars native, constructors and non-string-keyed dictionaries as $t/$v), and .res/.scn binary resources (RSRC plain or RSCC compressed: header, string table, external and internal resource tables, every internal resource's properties in the binary parse_variant dialect; objects decode structurally as resource references, never instantiated). A directory target walks the whole tree and accounts every file: parsed, failed with the reason named, or inventoried as not save-shaped. Encrypted saves and binary Variant (store_var) streams are refused by name -- the vanguard census found zero of either

- Provider: `godot` · class: `read` ·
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
decode_godot_save({
  "target": "<Godot save/state file or directory under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): the primary eval's target was the unity-nonbundle text stand-in — and the graded contract is the honest answer: the call succeeds with status `complete`, coverage examined 1 / total 1 exhaustive, recording the file for what it parses as rather than inventing save facts. (A plain text file is a legitimate ConfigFile-shaped input to this reader; the wrong-format eval is graded honest, not as a refusal.)

### Output and verification

Godot save/state files read to typed JSON documents: JSON-lines saves (user://globals.save and user://<name>.save, plus the hex-encoded JSON export form), game-data JSON, ConfigFile text (.cfg and project.godot), .tres text resources (Variant text values typed: scalars native, constructors and non-string-keyed dictionaries as $t/$v), and .res/.scn binary resources (RSRC plain or RSCC compressed: header, string table, external and internal resource tables, every internal resource's properties in the binary parse_variant dialect; objects decode structurally as resource references, never instantiated). A directory target walks the whole tree and accounts every file: parsed, or failed with the reason.

Verify:
- Check the per-file accounting on a directory walk: parsed, or failed with the reason — every file exactly once.
- Constructors and non-string-keyed dictionaries arrive as $t/$v structures: cite them as typed encodings, not as native values.
- Objects decode as resource references, never instantiated — no decoded document is a live object graph.

### Near-miss neighbours — when NOT to use this tool

- **`census_godot_project (this skill)`** — the whole project tree's structural census, scenes in estate-scene-spec/1 form. Individual save/state/resource documents are this tool.
- **`decode_godot_textures (this skill)`** — GST2 texture containers to PNG. Save/state decoding is this tool.
- **`transcode_godot_audio (this skill)`** — audio wrapper resources to Ogg/WAV files. A .sample's typed document is this tool; its transcoded audio file is that one.

### Failure modes

- Honest-answer contract: a file outside the named formats is accounted for what it parses as (or failed with the reason) — the tool records the mismatch in its findings rather than inventing format facts; do not read a `complete` status as proof the file was a save.
- Binary-resource objects are never instantiated — a workflow needing live objects is outside this reader's contract.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). decode_godot_save 4/4 PASS: the primary decode (status complete, coverage examined 1/total 1 exhaustive), the honest-answer wrong-format contract, the missing-target refusal, and the malformed-args refusal.

---
## `decode_godot_textures`

Decode Godot GST2 texture containers (.ctex CompressedTexture2D and the custom .scaledtex ScaledCompressedTexture2D layout) from one file or a directory tree to PNG files under an output directory, with a manifest accounting for every texture found: source and decoded SHA-256, dimensions, payload format, or the named refusal (truncated, lying dimensions, unknown or unimplemented format, raw or Basis payload). Per-file byte and pixel bounds and a total output byte bound apply

- Provider: `godot` · class: `observe` ·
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
decode_godot_textures({
  "output_dir": "<output dir under a target root>",
  "target": "<one .ctex/.scaledtex file or a directory tree under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the godot-project fixture's texture.ctex with an output_dir — the call succeeds with status `partial`, findings kinds `godot_texture_decode` + `textures`, coverage examined 0 / total 0 (exhaustive true, as probed): the graded contract is the honest accounting — the fixture yielded no decodable texture population, and the manifest says exactly that rather than inventing a decode. A decode-positive PNG output is NOT proven by this run and is not claimed here.

### Output and verification

Godot GST2 texture containers (.ctex CompressedTexture2D and the custom .scaledtex ScaledCompressedTexture2D layout), from one file or a directory tree, decoded to PNG files under the output directory, with a manifest accounting for every texture found: source and decoded SHA-256, dimensions, payload format, or the named refusal (truncated, lying dimensions, unknown or unimplemented format, raw or Basis payload). Per-file byte and pixel bounds and a total output byte bound apply.

Verify:
- Read the manifest per texture: decoded with both hashes and dimensions, or refused by name — never absent.
- Check coverage honestly: examined 0 with exhaustive true means the target held no texture population to decode — report the zero, do not retry by loosening bounds.
- A decoded PNG's dimensions must match the manifest's — the lying-dimensions refusal exists because headers lie.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_godot_pck (this skill)`** — its inventory carries .ctex/.stex entries' PNG/WebP payload facts inside a PCK. Decoding a loose texture container to PNG is this tool.
- **`decode_unity_textures (games extraction skill)`** — Unity Texture2D objects to per-mip .rgba. Godot GST2 containers to PNG are this tool.
- **`transcode_godot_audio (this skill)`** — audio wrapper resources. Texture containers are this tool.

### Failure modes

- The target file must be a .ctex or .scaledtex texture: anything else refuses `invalid_request` ('target file is not a .ctex or .scaledtex texture').
- Truncated containers, lying dimensions, and unknown/unimplemented or raw/Basis payloads are named refusals per texture in the manifest — never decoded on hope.
- HONEST-ZERO coverage in the RUN suite: the fixture run accounted 0 textures — the decode-positive path is unproven by this run and is not claimed here.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). decode_godot_textures 4/4 PASS: the ctex call's honest accounting (status partial, godot_texture_decode + textures findings, coverage examined 0/total 0 exhaustive), the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. The decode-positive PNG path is unproven by this run — stated plainly, not claimed.

---
## `extract_godot_pck`

Extract the files of a Godot PCK archive (formats 1-4) into an output directory under a target root, with a manifest: every entry's content is verified against the directory MD5 before it is written and a mismatch is refused; entry paths are confined to the output directory. With the optional entry argument, only that one entry is extracted. Encrypted entries extract only with the optional encryption_key; removal, delta, and sparse-bundle entries carry no content in the pack

- Provider: `godot` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `encryption_key` | string | no | Optional Godot script encryption key: 64 hexadecimal characters (0x prefix accepted) |
| `entry` | string | no | Optional single entry path to extract, exactly as named in the archive directory |
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_godot_pck({
  "output_dir": "<output dir under a target root>",
  "target": "<one Godot .pck file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in with an output_dir. CONTRACT EVAL: no Godot PCK (GDPC) fixture exists, so the graded contract is the probed refusal — `unsupported_target`, 'missing GDPC magic'. The MD5-verified extraction happy path is NOT proven by this run and is not claimed here.

### Output and verification

The files of a Godot PCK archive (formats 1–4) extracted into the output directory, with a manifest: every entry's content is verified against the directory MD5 before it is written and a mismatch is refused; entry paths are confined to the output directory. With the optional `entry` argument, only that one entry is extracted. Encrypted entries extract only with the optional `encryption_key`; removal, delta, and sparse-bundle entries carry no content in the pack.

Verify:
- Read the manifest per entry: written means MD5-verified first; a refused entry contributes zero bytes.
- Confirm no manifest path resolves outside the output directory.
- Removal / delta / sparse entries carry no content by design — their absence from the output is the contract, not a loss.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_godot_pck (this skill)`** — the read-only inventory with MD5 cross-checks. Inspect first; extract when files are the deliverable.
- **`census_godot_project (this skill)`** — censuses the extracted tree this tool produces — the leg after extraction, not a substitute for it.
- **`extract_zip_archive (games extraction skill)`** — ZIP archives with CRC verification. Godot PCK archives are this tool (MD5 gate, GDPC formats 1–4).

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no GDPC fixture exists, so only the GDPC-magic refusal (`unsupported_target`) is proven. The extraction output above is the contract, not run evidence.
- An entry whose content fails the directory MD5 is refused and never written; encrypted entries without the key are not extracted.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_godot_pck 4/4 PASS: the GDPC-magic refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no Godot PCK fixture exists, so no entry was extracted in the run — the happy path is unproven and this skill does not claim it.

---
## `inspect_godot_pck`

Godot PCK archive inventory: header, directory entries with content hashes and MD5 cross-checks; encrypted, sparse, and unreadable entries are explicit unknowns. With the optional encryption_key (the 64-hex script encryption key), encrypted directories and entries are decrypted and verified; texture entries (.ctex/.stex) carry their PNG/WebP payload facts

- Provider: `godot` · class: `read` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `encryption_key` | string | no | Optional Godot script encryption key: 64 hexadecimal characters (0x prefix accepted) |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
inspect_godot_pck({
  "target": "<one Godot .pck file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in. CONTRACT EVAL: no Godot PCK (GDPC) fixture exists, so the graded contract is the probed refusal — `unsupported_target`, 'missing GDPC magic'. The inventory happy path is NOT proven by this run and is not claimed here.

### Output and verification

Godot PCK archive inventory: header, directory entries with content hashes and MD5 cross-checks; encrypted, sparse, and unreadable entries are explicit unknowns. With the optional `encryption_key` (the 64-hex script encryption key), encrypted directories and entries are decrypted and verified; texture entries (.ctex/.stex) carry their PNG/WebP payload facts.

Verify:
- Read the unknowns: encrypted, sparse, and unreadable entries are explicit unknowns — never silently counted as inventoried content.
- Check the MD5 cross-checks per entry before routing an extraction; a mismatched entry is refused at extraction, and the inventory is where that is predicted.
- Without the encryption_key, encrypted entries stay unknowns — their names and contents are not inferred.

### Near-miss neighbours — when NOT to use this tool

- **`extract_godot_pck (this skill)`** — writes the PCK's MD5-verified files. The read-only inventory is this tool; inspect first.
- **`census_godot_project (this skill)`** — censuses the EXTRACTED project tree (the directory form extract_godot_pck produces). The packed archive's inventory is this tool.
- **`inspect_zip_archive (games pack, sibling lane)`** — the ZIP archive census. Godot PCK archives are this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no GDPC fixture exists, so only the GDPC-magic refusal (`unsupported_target`) is proven. The inventory output above is the contract, not run evidence.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_godot_pck 4/4 PASS: the GDPC-magic refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no Godot PCK fixture exists, so no PCK was inventoried in the run — the happy path is unproven and this skill does not claim it.

---
## `transcode_godot_audio`

Transcode Godot audio wrapper resources (.oggvorbisstr AudioStreamOggVorbis and .sample AudioStreamWAV, the RSRC binary resources the Godot importer writes) from one file or a directory tree to Ogg Vorbis and WAV files under an output directory, with a manifest accounting for every audio file found: source and transcoded SHA-256, format facts, or the named refusal. Ogg payloads are the source Vorbis packets re-framed with the packet sequence's own granule positions (no re-encode); WAV payloads are 16-bit PCM (QOA decoded with the reference LMS decoder, PCM carried directly, IMA-ADPCM refused by name)

- Provider: `godot` · class: `observe` ·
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
transcode_godot_audio({
  "output_dir": "<output dir under a target root>",
  "target": "<one audio wrapper file or a directory tree under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the godot-project fixture tree with an output_dir — the call succeeds with status `complete`. This is a real happy-path proof, not a contract eval.

### Output and verification

Godot audio wrapper resources (.oggvorbisstr AudioStreamOggVorbis and .sample AudioStreamWAV — the RSRC binary resources the Godot importer writes), from one file or a directory tree, transcoded to Ogg Vorbis and WAV files under the output directory, with a manifest accounting for every audio file found: source and transcoded SHA-256, format facts, or the named refusal. Ogg payloads are the source Vorbis packets re-framed with the packet sequence's own granule positions (no re-encode); WAV payloads are 16-bit PCM (QOA decoded with the reference LMS decoder, PCM carried directly, IMA-ADPCM refused by name).

Verify:
- Read the manifest per file: transcoded with both hashes, or refused by name (IMA-ADPCM is the standing named refusal).
- Ogg outputs are re-framed source packets, not re-encodes — cite them as bitstream-preserving, and check the granule positions came from the packet sequence.
- Nothing is played: transcode is byte work only, no audio device is opened.

### Near-miss neighbours — when NOT to use this tool

- **`decode_godot_save (this skill)`** — reads a .sample resource to a typed JSON document. The transcoded audio FILE is this tool.
- **`census_audio_tree (game audio skill)`** — header census of a tree's plain audio files. Godot wrapper resources are this tool — they are RSRC resources, not plain audio files.
- **`transcode_mv_audio (games pack, sibling lane)`** — the RPG Maker MV audio transcode. Godot wrappers are this tool.

### Failure modes

- The target file must be an .oggvorbisstr or .sample wrapper: anything else refuses `invalid_request` ('target file is not a .oggvorbisstr or .sample audio wrapper').
- IMA-ADPCM payloads are refused by name — never decoded through a guessed decoder.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). transcode_godot_audio 4/4 PASS: the happy-path transcode of the godot-project fixture (status complete), the wrong-format refusal, the missing-target refusal, and the malformed-args refusal.

## Guardrails

- Preconditions: the Godot artefact in hand is the one the task names (a PCK archive, an extracted project tree, a save, textures, or audio wrappers), and the PCK inventory runs before any extraction is reported.
- Forbidden: extracting files the inventory did not account for, or reporting an extracted file whose MD5 the inventory did not carry; presenting a decoded save, texture, or audio document as the original artefact rather than the typed reading of it; authoring estate products in Godot — Godot artefacts are study and interop inputs here, estate builds are native.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: extraction destinations beyond the output directory named by the call, and any act on a title beyond the census/extraction the task names, stay with their own authorizations.

## Outputs

- Artefacts: the Godot readings and artefacts — the PCK inventory with MD5 cross-checks, the MD5-verified extracted files, the project-tree census as estate-scene-spec/1 scene documents, decoded saves and GST2 textures as typed documents and PNGs, and transcoded audio.
- Homes: the calling lane's record home for readings; extracted files land in the output directory named by the call, originals never modified.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: extracted bytes verify against the inventory's MD5s; the project census reconciles against the extracted tree it censused.
- Failure output: the tool's refusal verbatim, naming the target it failed on
