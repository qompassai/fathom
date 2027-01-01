---
name: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets
description: >-
  Extract assets from game bundles and archives with fathom's write-side games
  tools: bundle payload extraction, object-level payload documents, AudioClip
  extraction and decode, Texture2D decode, CRC-verified ZIP extraction, and
  the census-driven normalization pre-pass — every outcome a manifest entry,
  every write confined to the configured roots. Covers 6 fathom tools, each
  with a full section (call shape, worked example, verification, near-miss
  neighbours, failure modes). Use when assets must come out of a game title —
  payloads from a Unity bundle or SerializedFile, object-level documents,
  decoded audio clips or textures, the files of a ZIP archive, or a whole
  asset tree normalized so standard loaders can read it. Trigger keywords:
  extract_unity_bundle, extract_unity_payloads, extract_unity_audio_clips,
  decode_unity_textures, extract_zip_archive, normalize_asset_tree, bundle
  extraction, payload extraction, texture decode, zip extraction, asset
  normalization.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - extract_unity_bundle
    - extract_unity_payloads
    - extract_unity_audio_clips
    - decode_unity_textures
    - extract_zip_archive
    - normalize_asset_tree
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom game asset extraction — bundle payloads, object payloads, clips, textures, archives, normalization

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The write side of the games pack. Every verb here lands files under a target root and answers with a manifest in which *every* outcome appears — extracted, refused by name with its reason, or not carried — because a manifest that lists only successes is a failed leg, not a clean one. The census family (sibling skill) runs first: its claims are what these manifests are checked against. Two disciplines recur: writes never leave the configured roots (an outside `output_dir` is a whole-call refusal), and nothing is fabricated — a bundle with no payload-bearing objects extracts zero, a texture whose stream is unavailable is dispositioned by name, and zero bytes are written in both cases.

## The workflow — how the family composes

1. **Census first** (sibling census skill): `census_game_tree` for the title's claims, `inspect_unity_bundle` for the bundle's layout, `census_unity_media_objects` for the media counts. Extraction over an uncensused target has nothing to verify against.
2. **`normalize_asset_tree`** when the asset census found prefixed bundles: the pre-pass strips prefixes into a mirrored output tree only where the declared-size arithmetic re-verifies on the bytes; originals are never modified, and refused / not-carried files are named in its manifest.
3. **Bundle payloads — `extract_unity_bundle`** for the bundle's extractable payloads (TextAsset bytes verbatim, Texture2D metadata + raw payload, MonoBehaviour payloads + moc3 carves); **`extract_unity_payloads`** when the deliverable is object-level documents (Texture2D→PNG, Mesh→OBJ + skin sidecar, native-class JSON, AnimationClip curve documents, type-tree-decoded MonoBehaviours).
4. **Media classes — `extract_unity_audio_clips`** for a `*_Data` directory's AudioClips (raw streamed bytes + FSB5 census + per-subsound WAV decode, each WAV measured back against the header's declared sample count) and **`decode_unity_textures`** for Texture2D objects (per-mip `.rgba` + manifest; streamed textures resolve only against their own container's `.resS`).
5. **`extract_zip_archive`** for plain ZIP archives: every entry verified against central-directory size + CRC-32 before landing; refusals are per-entry by name (CRC, path traversal, unsupported/encrypted method) — a truncated central directory refuses the whole call.

At every step, read the manifest as the result: entries extracted, refused, and skipped must account for everything the census claimed. The lane-discipline companion is `ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games` (config, allow-list, launch discipline); the end-to-end composition is `ai-mcp-mcp-skill-over-mcp-async-run-fathom-game-pipeline`.

## `extract_unity_bundle`

Extract payloads from a UnityFS bundle (formats 6-8) or standalone SerializedFile into an output directory under a target root, with a manifest: TextAsset script bytes verbatim, Texture2D metadata plus raw payload (pixels not decoded), MonoBehaviour raw payloads plus carved moc3 spans; LZMA-compressed blocks info and data blocks are decoded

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
extract_unity_bundle({
  "output_dir": "<output dir under a target root>",
  "target": "<UnityFS bundle or SerializedFile under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): the generated UnityFS bundle lands exactly its one extractable payload (readme.txt, 26 B) — extracted 1 of 1, bytes_written 26, carves 0 (no moc3 spans exist in the fixture and none are invented), coverage exhaustive, status `complete`. The SerializedFile node is censused, not payload-extracted, by this verb.

### Output and verification

Payload files in the output directory plus a manifest accounting for every entry: TextAsset script bytes verbatim, Texture2D metadata plus raw payload (pixels not decoded), MonoBehaviour raw payloads plus carved moc3 spans; LZMA-compressed blocks-info and data blocks are decoded. Formats: UnityFS bundles 6–8 or a standalone SerializedFile.

Verify:
- Reconcile the manifest against inspect_unity_bundle's node census for the same bundle: extracted + otherwise-dispositioned must account for everything.
- Check bytes_written against the payloads' sizes; carve counts are claims — a fixture with no moc3 spans must report carves 0.
- Confirm coverage.exhaustive before treating the extraction as the bundle's full payload set.

### Near-miss neighbours — when NOT to use this tool

- **`extract_unity_payloads (this skill)`** — object-level documents: Texture2D decoded to PNG, Mesh as OBJ + skin sidecar, native-class JSON, AnimationClip curve documents. This tool lands raw payloads; that one interprets objects.
- **`inspect_unity_bundle (games census skill)`** — the read-only bundle census. Run it first; extract when payload files are the deliverable.
- **`extract_unity_media_objects (games pack, pending evals)`** — the media-object extraction verb. Bundle payload extraction is this tool.

### Failure modes

- An `output_dir` outside the configured roots is a whole-call `access_denied` refusal — extraction never writes outside the roots, however valid the bundle is.
- Observe-class: this tool is default-deny until named in `allow_tools` (verified live for the game-extract proof pair) — a refusal on a deny config is the gate working, not a tool failure.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). extract_unity_bundle 2/2 PASS: the single-payload extraction exact, and the outside-roots output refusal.

---
## `extract_unity_payloads`

Extract object-level Unity payloads from a UnityFS bundle, a standalone SerializedFile, or a directory of them, into an output directory under a target root, with a manifest: Texture2D decoded to PNG, Mesh emitted as deterministic OBJ with geometry facts plus a fathom-unity-skin/1 sidecar (bind-pose matrices, per-vertex bone weights/indices, blend-shape names and deltas), TextAsset script bytes verbatim with a content classification (Spine JSON named with its version), GameObject / Transform / RectTransform / SkinnedMeshRenderer / Sprite / SpriteRenderer as native-class JSON documents (SMR bone-binding tables, Transform hierarchies, sprite vertex/ bone-weight data and renderer pairing), AnimationClip as a fathom-animation-clip/1 curve document (legacy curves plus streamed / dense / constant reconstruction), MonoBehaviour as raw bytes plus a type-tree-decoded document where the type tree is present (managed references decoded through the file's referenced-type table; tree-less objects may borrow a sibling file's tree via the optional typetree_cache_dir); unsupported variants are refused by name per object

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
| `typetree_cache_dir` | string | no | Optional sibling type-tree cache directory under a configured target root: type trees are persisted there keyed by (class, type hash), and tree-less objects borrow a hash-matching sibling tree (exact consumption still required) |

Worked example (from the tool's probe/eval fixtures):

```json
extract_unity_payloads({
  "output_dir": "<output dir under a target root>",
  "target": "<UnityFS bundle, SerializedFile, or dir of them, under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): the tiny generated bundle (5 GameObject-class objects, no Texture2D/Mesh/Sprite payloads) dispositions all 5 entries and extracts 0 — bytes_written 0, status `complete`. Zero extracted is the honest result for this fixture; no payload outputs are fabricated for objects that carry none.

### Output and verification

Object-level payload documents in the output directory plus a manifest dispositioning every entry: Texture2D decoded to PNG; Mesh as deterministic OBJ with geometry facts plus a fathom-unity-skin/1 sidecar (bind-pose matrices, per-vertex bone weights/indices, blend-shape names and deltas); TextAsset bytes verbatim with a content classification (Spine JSON named with its version); GameObject / Transform / RectTransform / SkinnedMeshRenderer / Sprite / SpriteRenderer as native-class JSON documents; AnimationClip as a fathom-animation-clip/1 curve document; MonoBehaviour as raw bytes plus a type-tree-decoded document where the type tree is present (tree-less objects may borrow a sibling file's tree via `typetree_cache_dir`). Unsupported variants are refused by name per object.

Verify:
- Reconcile the manifest: every entry dispositioned (extracted / refused-by-name / skipped_budget) — the extracted count alone is not the result.
- Treat 0 extracted with all entries dispositioned and status `complete` as a valid outcome, not a failure to retry harder.
- For MonoBehaviour documents, note whether the type tree was native or borrowed via the cache — provenance differs and the manifest records it.

### Near-miss neighbours — when NOT to use this tool

- **`extract_unity_bundle (this skill)`** — bundle payloads raw: TextAsset bytes, Texture2D metadata + raw payload, MonoBehaviour payloads + moc3 carves. Object-interpreted documents are this tool.
- **`decode_unity_textures (this skill)`** — Texture2D objects decoded per-mip to .rgba with a format manifest. This tool's texture route is PNG via the payload rung — choose by the deliverable's form.
- **`expand_unity_monobehaviours (games pack, pending evals)`** — expansion of MonoBehaviour payloads. The payload rung's MonoBehaviour documents are this tool.

### Failure modes

- Unsupported object variants are refused by name per object in the manifest — one refusal does not fail the run, and no document is fabricated for a refused object.
- Tree-less MonoBehaviours without a hash-matching sibling tree (and no `typetree_cache_dir`) cannot be type-tree-decoded; they land as raw bytes with that disposition, not as invented documents.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). extract_unity_payloads 1/1 PASS: the disposition-all, extract-zero contract on the payload-free bundle. Named boundary (suite record): sprite/texture payload extraction is proven on harvested real files in the games-remainder tranche — this skill claims the contract the run proved, not the remainder's evidence.

---
## `extract_unity_audio_clips`

Extract and decode the AudioClips of a Unity *_Data directory into an output directory under a target root, with a manifest: per clip the header facts and streamed bytes written verbatim as the raw artifact, the FSB5 bank census of those bytes, and a decode of every subsound to a WAV artifact (PCM rewrapped in-process; compressed subsounds offered to vgmstream-cli when the operator allowlisted it in allow_programs and it is installed under a decoders root). Every decoded WAV is measured back against the FSB5 header's declared sample count. Decode is byte work only: nothing is played and no audio device is opened. Every outcome is a manifest entry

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
extract_unity_audio_clips({
  "output_dir": "<output dir under a target root>",
  "target": "<Unity *_Data dir under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19) — EXEMPTION CONTRACT: the harvested data dir carries no AudioClip (its media population is 1 Texture2D + 1 Sprite), so the graded contract is the graceful zero: the composite completes with entries 0, subsounds 0, subsounds_decoded 0, exhaustive coverage, status `complete`, and no fabricated clips. The clip-bearing eval lands when a *_Data fixture with a streamed AudioClip is harvested (games-remainder tranche).

### Output and verification

Per AudioClip in the *_Data directory: the header facts, the streamed bytes written verbatim as the raw artifact, the FSB5 bank census of those bytes, and a decode of every subsound to a WAV artifact (PCM rewrapped in-process; compressed subsounds offered to vgmstream-cli when the operator allowlisted it in allow_programs and it is installed under a decoders root) — every decoded WAV measured back against the FSB5 header's declared sample count. Every outcome is a manifest entry. Decode is byte work only: nothing is played, no audio device is opened.

Verify:
- Reconcile entries against census_unity_media_objects' audio_clips count for the same directory.
- Check each decoded WAV's measured sample count against its FSB5 header's declared count — the tool measures back, and a mismatch is a defect to surface, not to smooth over.
- Read the per-subsound decode branch (in-process PCM vs vgmstream) from the manifest before claiming how a compressed clip was decoded.

### Near-miss neighbours — when NOT to use this tool

- **`census_unity_media_objects (games census skill)`** — counts and locates the directory's AudioClips. Census first; this tool when the decoded files are the deliverable.
- **`extract_fsb5_audio (game audio skill)`** — subsound streams of a standalone FSB5 bank file. Clips inside a Unity data directory are this tool.
- **`analyze_audio_file (game audio skill)`** — measures one decoded audio file (peak/RMS/spectral). Run it on this tool's WAV output when measurements are the question.

### Failure modes

- A directory with no AudioClips completes with 0 entries and exhaustive coverage — the honest zero, not an error and not a prompt to fabricate clips.
- Compressed subsounds decode only through an allowlisted, installed vgmstream-cli; without it they land as raw artifacts with that disposition in the manifest, not as silent WAVs.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). extract_unity_audio_clips 1/1 PASS — an EXEMPTION CONTRACT eval (GAMES-SLICE §2.14): the zero-clip graceful-completion contract is what the run proved; the clip-bearing happy path is named as landing with the games-remainder tranche, and this skill does not claim it early.

---
## `decode_unity_textures`

Decode Texture2D objects (BC1/BC3, BC7, BC6H, the rung 2 uncompressed family, and the Crunched DXT1/DXT5 wrappers) from the SerializedFiles under a target directory (or a single SerializedFile / UnityFS bundle target) into per-mip-level .rgba files under an output directory, with a JSON manifest (name, format, dimensions, per-level SHA-256). The descent mirrors the media census: loose SerializedFiles under every census name (*.assets, level<N>, globalgamemanagers, ...) plus the serialized nodes of UnityFS bundles. Layouts are pinned per Unity generator version (D-1654 census era map) and validated by mip-chain size arithmetic; streamed textures resolve only against their own container's .resS resource (a bundle node, or a sibling .resS file); other formats and unresolvable streams are recorded as unsupported, never guessed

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
decode_unity_textures({
  "output_dir": "<output dir under a target root>",
  "target": "<dir of SerializedFiles, one SerializedFile, or a UnityFS bundle, under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19) — EXEMPTION CONTRACT: the harvested data dir's single Texture2D (the Unity logo splash, DXT5 2048x1024) streams from a .resS sibling that was not harvested, so the graded contract is the named disposition: the texture is reported `resource_unavailable` BY NAME with its format and dimensions, the note names the missing .resS, and zero bytes are written. The decode-positive eval lands with the games-remainder tranche once a self-contained texture fixture exists.

### Output and verification

Per-mip-level `.rgba` files in the output directory plus a JSON manifest (name, format, dimensions, per-level SHA-256) for every decoded Texture2D: BC1/BC3, BC7, BC6H, the uncompressed family, and the Crunched DXT1/DXT5 wrappers. The descent mirrors the media census — loose SerializedFiles under every census name plus the serialized nodes of UnityFS bundles; layouts are pinned per Unity generator version and validated by mip-chain size arithmetic. Streamed textures resolve only against their own container's .resS resource.

Verify:
- Check the manifest per texture: decoded with per-level hashes, or dispositioned (`resource_unavailable` / unsupported) by name — never absent.
- Zero bytes written with every texture dispositioned is a complete honest result when the streams are unavailable; it is not a decode to retry by guessing.
- Confirm a decoded texture's dimensions and format against census_unity_media_objects' row for the same object.

### Near-miss neighbours — when NOT to use this tool

- **`census_unity_media_objects (games census skill)`** — censuses the textures (dimensions, format, stream locators) without decoding. Run it first to learn which textures can resolve their streams.
- **`extract_unity_payloads (this skill)`** — its Texture2D route emits PNG as part of the object-document rung. Per-mip .rgba decode with the format manifest is this tool.
- **`extract_unity_media_objects (games pack, pending evals)`** — the media-object extraction verb. Texture2D decoding to .rgba is this tool.

### Failure modes

- A streamed texture whose .resS resource is unavailable is dispositioned `resource_unavailable` by name (real name, format, dimensions recorded) with zero bytes written — the tool never decodes from nothing and never fabricates a .rgba output.
- Formats outside the supported families are recorded as unsupported, never guessed at; layouts failing mip-chain size validation are not decoded on hope.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). decode_unity_textures 1/1 PASS — an EXEMPTION CONTRACT eval (GAMES-SLICE §2.10): the resource_unavailable-by-name contract is what the run proved; the decode-positive eval is named as landing with the games-remainder tranche, and this skill does not claim it early.

---
## `extract_zip_archive`

Extract the files of a ZIP archive into an output directory under a target root, with a manifest: stored and deflated entries are decoded and verified against their central-directory size and CRC-32 before landing; encrypted entries and other compression methods are refused per entry, by name, in the manifest; entry paths are confined to the output directory

- Provider: `archive` · class: `observe` ·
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
extract_zip_archive({
  "output_dir": "<output dir under a target root>",
  "target": "<ZIP archive under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): the F2 ground-truth ZIP (stored hello.txt 14 B, deflated data.bin 1024 B from 282 stored bytes, deflated sub/nested.txt 15 B) extracts all 3 entries, bytes_written 1053, every entry verified against central-directory size + CRC-32 before landing, and the manifest's per-entry SHA-256 equal to the fixture's known content hashes.

### Output and verification

The archive's files in the output directory plus a manifest: stored and deflated entries are decoded and verified against their central-directory size and CRC-32 before landing; each entry records its method, stored vs declared sizes, SHA-256, and disposition. Encrypted entries and other compression methods are refused per entry, by name, in the manifest; entry paths are confined to the output directory.

Verify:
- Reconcile the manifest entry-by-entry: extracted with matching SHA-256, or refused by name with its class (`refused_crc` / `refused_path` / `refused_method`) — the extracted count alone is not the result.
- Check bytes_written counts only honestly landed entries; refused entries contribute zero.
- Confirm no path in the manifest resolves outside the output directory.

### Near-miss neighbours — when NOT to use this tool

- **`extract_rar_archive / extract_xp3_archive / extract_renpy_archive (games pack, pending evals)`** — the format-specific archive verbs for RAR, KiriKiri XP3, and Ren'Py RPA. ZIP archives are this tool; other containers route to their own verbs.
- **`inspect_zip_archive (games pack, pending evals)`** — the read-only ZIP census. Inspect when only the inventory is needed; extract when files are the deliverable.
- **`export_evidence_bundle (core pack)`** — seals evidence envelopes into a verifiable, content-addressed bundle. A ZIP for transport or unpacking is not evidence, and this tool's output is not a bundle.

### Failure modes

- A CRC-corrupt entry is refused BY NAME (`refused_crc`) with zero bytes written — the refusal is per-entry in the manifest, the call itself succeeds, and the corrupt bytes never land.
- A traversal entry (`../evil.txt`) is `refused_path` with no hash and no bytes, while honest entries in the same archive still extract — a traversal entry never writes outside the output directory and does not poison the honest entries.
- An unsupported/encrypted method entry is `refused_method` by name (method recorded), per entry.
- A truncated end-of-central-directory is a whole-call refusal coded `artifact_integrity_mismatch` — a ZIP whose directory cannot be trusted yields no partial extraction at all.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). extract_zip_archive 5/5 PASS in the run: the known-entries extraction exact, CRC refusal, zip-slip refusal, truncated-directory whole-call refusal, unsupported-method refusal. A sixth suite eval (cross-session task-flow collection of the same ZIP) was added to the suite after the run and is NOT part of the proven 36 — it is unproven until the eval programme runs it.

---
## `normalize_asset_tree`

Bundle normalization pre-pass over a whole title asset tree, driven by the census_asset_tree classes: prefixed_unityfs bundles are stripped to offset 0 into the mirrored path of an output tree ONLY IF the declared-size arithmetic re-verifies on the bytes read for writing (declared == filesize - offset, stripped length == declared exactly; any failure is refused by name and excluded), plain_unityfs bundles pass through byte-identical, and encrypted_looking / unknown files are not copied but named in the manifest as not carried (a UnityFS-shaped header that fails verification is refused, not carried). Originals are never modified; the output tree root carries a deterministic normalization-manifest.json (per-file class, action, offset, declared size, output SHA-256; summary counts per action), which is also the verb's evidence finding

- Provider: `game` · class: `observe` ·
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
normalize_asset_tree({
  "output_dir": "<new output tree dir under a target root>",
  "target": "<title asset tree dir under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): normalizing the census fixture tree strips the prefixed bundle to offset 0 (its output sha256 equals the plain bundle's hash exactly — the frozen proof the strip is byte-correct), passes the plain bundle through byte-identical, refuses the size-lie file with the failed arithmetic named (`declared_size_mismatch`), and does not carry the two non-bundle files: summary stripped 1, passed_through 1, refused 1, not_carried 2, output 996 B. Originals unmodified.

### Output and verification

A mirrored output tree plus `normalization-manifest.json` at its root (also the verb's evidence finding): per file — its census class, action, offset, declared size, output SHA-256 — and summary counts per action. `prefixed_unityfs` bundles are stripped to offset 0 ONLY IF the declared-size arithmetic re-verifies on the bytes read for writing (declared == filesize − offset; stripped length == declared exactly); `plain_unityfs` bundles pass through byte-identical; `encrypted_looking` / `unknown` files are not copied but named in the manifest as not carried; a UnityFS-shaped header that fails verification is refused, not carried. Originals are never modified.

Verify:
- Read the manifest's summary counts against census_asset_tree's classes for the same tree — every censused file has exactly one action.
- Spot-check a stripped bundle's output SHA-256 against its plain counterpart where one exists; the strip is proven byte-exact or it is refused.
- Confirm the source tree is untouched (mtimes/hashes) — all writes belong to the output tree.
- Read the not-carried and refused names before loading the output tree: the manifest, not the directory listing, is the completeness record.

### Near-miss neighbours — when NOT to use this tool

- **`census_asset_tree (games census skill)`** — produces the classes this pre-pass is driven by. Census first — normalization over an uncensused tree has no contract to answer to.
- **`extract_unity_bundle (this skill)`** — extracts one bundle's payloads. Normalization is the whole-tree pre-pass that makes prefixed bundles loadable before any per-bundle work.

### Failure modes

- An `output_dir` inside the source tree is a whole-call `access_denied` refusal — normalization writes a new tree and must never write into the tree it is reading.
- A prefixed bundle whose declared-size arithmetic fails on the bytes read for writing is refused by name and excluded — never stripped on the header's say-so.
- `encrypted_looking` files are noted in the manifest, never 'decrypted' by this verb.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). normalize_asset_tree 2/2 PASS: the byte-exact strip with the full action summary, and the output-inside-source refusal.

## Guardrails

- Preconditions: the sibling census family has run first over the target (census_game_tree, inspect_unity_bundle, census_unity_media_objects) — extraction over an uncensused target has nothing to verify against.
- Forbidden: writing outside the configured roots (an outside output_dir is a whole-call refusal, never worked around); fabricating an outcome — a bundle with no payload-bearing objects extracts zero, a texture whose stream is unavailable is dispositioned by name, and zero bytes are written in both cases; reporting a manifest that lists only successes (every outcome appears: extracted, refused by name with its reason, or not carried).
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the extracted asset tree plus its manifest: bundle payloads (TextAsset verbatim, Texture2D metadata + raw payload, MonoBehaviour payloads + moc3 carves), object-level documents (Texture2D→PNG, Mesh→OBJ + skin sidecar, native-class JSON, AnimationClip curve documents), AudioClip WAVs, per-mip .rgba texture decodes, and verified ZIP entries.
- Homes: the output directory under a configured target root named by the call; originals are never modified (normalize_asset_tree mirrors into its own output tree).
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: manifest entries extracted + refused + skipped account for everything the census claimed; each WAV is measured back against its header's declared sample count; ZIP entries verify against central-directory size + CRC-32 before landing.
- Failure output: the tool's refusal verbatim, naming the target it failed on
