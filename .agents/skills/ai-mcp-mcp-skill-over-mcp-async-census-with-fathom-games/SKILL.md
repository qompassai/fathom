---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games
description: >-
  Census shipped game trees and Unity artefacts with fathom's read-side games
  tools: whole-tree engine fingerprinting with its evidence, per-file asset
  classification that names what a standard bundle load skips, the Unity
  media-object census, and single-bundle inspection. Covers 5 fathom tools,
  each with a full section (call shape, worked example, verification,
  near-miss neighbours, failure modes). Use when a game title or Unity
  artefact must be censused before extraction — its engine fingerprinted, its
  asset tree classed, its media objects counted, or one bundle's layout
  inspected — and the census claims will be the record later legs verify
  against. Trigger keywords: census_game_tree, census_asset_tree,
  census_unity_media_objects, inspect_unity_bundle, game tree census, engine
  fingerprint, asset classification, UnityFS inspect, media objects census,
  route_intake_artifact, intake routing, signature routing.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_game_tree
    - census_asset_tree
    - census_unity_media_objects
    - inspect_unity_bundle
    - route_intake_artifact
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom games census — game trees, asset trees, Unity media objects, bundle inspection

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The census comes before any extraction: these four tools establish what a title *is* — its engine and the evidence for it, the class of every file in its asset tree, the media objects inside its Unity data directory, and the internal layout of any one bundle. Every claim they emit is a pure function of the target bytes, and their honesty rules are the contract the extraction family is later verified against: per-file findings where the tool classes files, whole-call refusals where the target itself is wrong, unknowns named rather than papered over. Nothing here decodes, extracts, or writes.

## The workflow — how the family composes

1. **`session_info` first** (core census skill): counts and profile from the live reply, never from this text.
2. **`census_game_tree`** over the title: the engine fingerprint with its evidence line, the container inventory with the reader named per container, per-class asset counts. This is the claim set every later leg answers to.
3. **`census_asset_tree`** over the asset tree: every file classed (plain / prefixed / encrypted-looking / unknown-with-reason), and the `not_attempted` summary naming the classes a standard bundle load silently skips. Prefixed or size-lying files found here route to `normalize_asset_tree` (extraction family) before any load is attempted.
4. **`inspect_unity_bundle`** per bundle the inventory names: format, blocks, node census — and the discipline that a declared-size discrepancy is a recorded fact, while the data hash is recorded *unverified*.
5. **`census_unity_media_objects`** on each Unity `*_Data` directory: the media population (audio / animation / texture / video) with per-object format facts — the counts the clip and texture extraction verbs will be checked against.

Routing: a refusal here is information, not an obstacle — a missing target, a file handed to a directory census, and a format the inspector refuses by name each stop the leg until the target or the question changes.
6. **`route_intake_artifact`** when ONE unknown file — not a tree — must be routed before any family is chosen: it matches the file head against its signature table (AKPK, USM, mhy1, UnityFS, Godot PCK/ctex, protected Unity bundles, PE, IL2CPP metadata standard + protected), carries signature / offset / structural checks / declared confidence per claim, names ambiguity instead of picking silently, invokes the identified family's landed reader through the registry (invoke=false stops at identification), and retains an intake-custody/1 manifest. A ZIP is recorded `unidentified` — the table carries no ZIP family — and a foreign file answers honestly (status partial, mismatch in the findings) rather than being misrouted.

## `census_game_tree`

Game-tree census and unified extraction manifest: engine fingerprint with its evidence (Unity, Unreal, Ren'Py, RPG Maker, KiriKiri/Tyrano, GameMaker, Flutter/Dart AOT, Electron/NW.js, hand-written HTML/JS), container inventory with SHA-256 and the reader that censuses each, and per-class asset counts

- Provider: `game` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_game_tree({
  "target": "<game tree dir under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): a synthetic Ren'Py tree (game/ with .rpy scripts, 3 files, 105 B) fingerprints as engine `renpy` on the evidence line 'game/ holds Ren'Py scripts', classes its files as 1 data + 2 script, and returns status `complete`; a Unity-shaped sibling (FixtureGame.exe + fixturegame_data/, 5 files, 695 B) fingerprints `unity` and names FixtureGame.exe as primary binary.

### Output and verification

The evidence envelope: a `game_census` finding (engine name + the evidence line for the fingerprint, file totals and bytes, per-class asset counts, the primary binary) plus a `game` finding repeating the engine and the container count; each container in the inventory carries its SHA-256 and the name of the reader tool that censuses it. `detail:summary` digests the facts; `page`/`page_size` page the findings.

Verify:
- Read the engine's evidence line, not just the name — the fingerprint is only as good as the evidence recorded for it.
- Reconcile files.total / files.bytes against the tree you pointed at; counts are pure functions of the bytes.
- Carry `unknowns[]` explicitly: an `engine` unknown with status `partial` is a bounded claim, not a failed call.
- Note the container inventory's named readers — they are the routing for the next legs.

### Near-miss neighbours — when NOT to use this tool

- **`census_combined_app (core pack)`** — censuses a Python application with a built JS frontend as one app. A game tree is not a combined app; the fingerprint census is this tool.
- **`census_asset_tree (this skill)`** — classes every file in an asset tree by bundle form; it does not fingerprint the engine or inventory containers. Run both: this tool says what the title is, that one says what its files are.
- **`census_unity_media_objects (this skill)`** — the media objects inside one Unity *_Data directory. For the whole tree's identity and inventory, this tool; for the media population, that one.

### Failure modes

- A nonexistent target is a whole-call refusal coded `target_unavailable` — no fingerprint and no empty census is fabricated for a tree that could not be read.
- An empty (evidence-free) tree censuses honestly: engine `unknown`, zero files, an `engine` unknown recorded, status `partial` — never a guessed engine.
- A target outside every configured target root is refused as unresolvable; fix the target or the config, not the call.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games.json`). census_game_tree 4/4 PASS: Ren'Py and Unity fingerprints exact, the missing-target refusal, and the empty-tree honest-unknown contract.

---
## `census_asset_tree`

Pre-flight asset census over a whole title asset tree: every file walked and classed mechanically as plain_unityfs (UnityFS magic at offset 0, declared bundle size reconciles exactly), prefixed_unityfs (magic within the 4096-byte scan window, declared size reconciles from that offset, offset recorded), encrypted_looking (no magic in the window, sample Shannon entropy at or above 7.5 bits/byte, supporting signals recorded), or unknown (reason named, including declared-size mismatches). The summary's not_attempted section names the classes a standard bundle load silently skips, with counts and bytes; unreadable files are errors by name, never skipped

- Provider: `game` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_asset_tree({
  "target": "<title asset tree dir under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): the 5-file asset tree (9,736 B) classes exactly — plain.bundle as `plain_unityfs` (declared 498), prefixed.bundle as `prefixed_unityfs` at offset 16, the size-lie file `unknown` with reason `declared_size_mismatch` (header declares 1,497; the file holds 498 from the offset), the tiny text file `unknown` with `sample_too_small`, and the high-entropy file `encrypted_looking` — classed, never decrypted. errors is empty: adversarial files are findings, not call failures.

### Output and verification

Per-file findings, one per walked file, each carrying its class (`plain_unityfs` / `prefixed_unityfs` with the offset recorded / `encrypted_looking` with its supporting signals / `unknown` with the reason named) and the declared-size reconciliation behind it; plus the summary whose `not_attempted` section names the classes a standard bundle load silently skips, with counts and bytes. Unreadable files appear as errors by name.

Verify:
- Check the summary's totals against the tree (files and bytes are mechanical).
- Read every `unknown` reason — a `declared_size_mismatch` file is not a bundle and must not be routed to one.
- Read the `not_attempted` section before planning a load: it names exactly what a standard load would silently skip.
- A `prefixed_unityfs` file routes to normalize_asset_tree (extraction family) before loading, with its offset recorded here.

### Near-miss neighbours — when NOT to use this tool

- **`census_game_tree (this skill)`** — fingerprints the engine and inventories containers for the whole tree; it does not class files by bundle form.
- **`normalize_asset_tree (extraction family)`** — acts on these classes — stripping prefixes into a new tree. This tool only reports; run it first, and let its classes drive the normalization.
- **`inspect_unity_bundle (this skill)`** — one bundle's internal layout, deep. This tool is the whole tree, shallow: class first, inspect the bundles that matter.

### Failure modes

- Per-file findings, never whole-call refusals, for adversarial *files*: a size-lie is an `unknown` finding with the mismatch named, not a failed census.
- `encrypted_looking` is a classification (entropy at or above 7.5 bits/byte plus supporting signals), never a decryption — no tool in this family decrypts.
- Unreadable files are errors by name in the result, never silently skipped.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). census_asset_tree 1/1 PASS: the five-file classifier contract exact, including the size-lie and sample-too-small reasons.

---
## `census_unity_media_objects`

Census the media objects (AudioClip, AnimationClip, Texture2D, VideoClip) inside the SerializedFiles of a Unity *_Data directory: per-object format facts parsed from the raw payloads (audio channels / frequency / length and its streamed-resource locator, animation curve counts / keyframe totals / muscle-clip timing and dense-clip facts, texture dimensions / format and its stream locator, video dimensions / frame rate / frame count / duration and its stream locator), per-file and total its stream locator), per-file and total counts by class, payloads that do not parse named as unparsed, and an FSB5 magic census of the directory's .resource / .resS stream files. Typetree-independent, like the MonoBehaviour census

- Provider: `unity` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_unity_media_objects({
  "target": "<Unity *_Data dir under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): the harvested Maji_Iki globalgamemanagers.assets data dir carries exactly 2 media objects — one Texture2D (DXT5, 2048x1024, format 12) and one Sprite (rect 2048x1024, 100 px/unit, bound to texture path_id 3) — and the census returns exactly that: textures 1, sprites 1, audio/animation 0, fsb5_magics_total 0.

### Output and verification

Per-object rows parsed from the raw payloads, typetree-independent: AudioClip (channels / frequency / length, streamed-resource locator), AnimationClip (curve counts, keyframe totals, muscle/dense clip facts), Texture2D (dimensions / format, stream locator), VideoClip (dimensions / frame rate / frame count / duration, stream locator) — with per-file and total counts by class, payloads that do not parse named as unparsed, and an FSB5 magic census of the directory's .resource / .resS stream files.

VideoClip limit (the Dec-5 fill's landed shape; fathom main, `unity.rs`): VideoClip payloads are census-only in this rung — the header facts and stream locator are reported, and the streamed video bytes are not extracted. A VideoClip payload that does not parse under the serialized layout is named in the result as such, not silently skipped.

Verify:
- Reconcile the totals by class against the directory's SerializedFiles — counts are the contract the extraction verbs are checked against.
- Read the unparsed list: an unparsed payload is named, not dropped, and bounds what extraction can promise.
- Use the stream locators to predict streamed-resource availability before promising a texture or clip decode.

### Near-miss neighbours — when NOT to use this tool

- **`census_unity_monobehaviours (games pack, pending evals)`** — the typetree MonoBehaviour census of the same directory. Media objects are this tool; script behaviours are that one.
- **`extract_unity_audio_clips (extraction family)`** — extracts and decodes the AudioClips this census counts. Census first; extract when the files are the deliverable.
- **`census_game_tree (this skill)`** — the whole tree's fingerprint and inventory. This tool is the media population of one *_Data directory.

### Failure modes

- The target must be a *_Data DIRECTORY: handed a bundle file, the call refuses with `invalid_request` and emits no partial census — a file target is a caller error, not a one-file census.
- Payloads that do not parse are named `unparsed` in the result, never silently omitted from the counts.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). census_unity_media_objects 2/2 PASS: the harvested data dir's exact totals, and the file-target refusal.

---
## `inspect_unity_bundle`

Unity UnityFS bundle (formats 6-8) or standalone SerializedFile (versions 9-22) census: blocks-info directory (LZ4, and LZMA decoded by the in-tree LZMA1 decoder), per-file type/object summaries with type trees skipped, and the data hash recorded as an unverified fact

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
inspect_unity_bundle({
  "target": "<UnityFS bundle or SerializedFile under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): the generated UnityFS fixture (byte-identical to fathom-native's own unit-test construction) inspects as format 8, one uncompressed block, 2 nodes (level0 SerializedFile with 5 objects + readme.txt 26 B), declared size 498 reconciling exactly with actual — and its blocks-info data hash asserted only as `recorded_unverified`, because the tool does not verify it.

### Output and verification

The container census: format (UnityFS 6–8, or SerializedFile versions 9–22), the blocks-info directory (LZ4 decoded; LZMA blocks-info and data blocks decoded by the in-tree LZMA1 decoder), per-file type/object summaries with type trees skipped, and the data hash recorded as an unverified fact (`data_hash_verification: recorded_unverified`). A declared/actual size discrepancy is recorded as a fact (`bundle_size_discrepancy`), not treated as an error.

LZMA shape (the Dec-5 fill; fathom main, `lzma1.rs` wired into `unity.rs`): the decoder reads Unity's LZMA-Alone-minus-size-field block shape (properties byte, 4-byte little-endian dictionary size, range-coded stream) and stops at exactly the block table's declared uncompressed size or the stream's end marker, whichever comes first. An end marker arriving early, an exhausted input, a distance reaching before the start of the output, or a malformed properties byte is a named error — never a partial decode. This decoder supersedes the readers SPEC §7.10 decline; an earlier version of this skill said LZMA was "reported, never decoded" — that is no longer true of the landed tool.

Verify:
- Never cite the data hash as verified — the result itself labels it `recorded_unverified`.
- Read declared vs actual size: a discrepancy is recorded, and a successful inspect is NOT evidence the bundle will extract.
- Use the node census (files, object counts) as the expectation the extraction manifest must reconcile against.

### Near-miss neighbours — when NOT to use this tool

- **`extract_unity_bundle (extraction family)`** — writes the bundle's payloads to an output directory. Inspect first — this tool never extracts; it decodes LZMA blocks-info and data blocks in-tree for the census only.
- **`census_asset_tree (this skill)`** — classes every file in a tree by bundle form. This tool is one bundle's internals.
- **`extract_unity_payloads (extraction family)`** — object-level payload documents from the bundle. Inspection is the read-only precursor, not a substitute.

### Failure modes

- A UnityFS format-5 bundle is refused by name — the error names the unsupported format instead of misparsing it.
- A non-UnityFS file is refused as unsupported; no bundle census is fabricated for bytes without the signature.
- A declared-size lie does NOT refuse the inspect: the discrepancy is recorded as a fact. Treating the lie as an inspect failure — or the successful inspect as extractability — misreads the contract both ways.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). inspect_unity_bundle 4/4 PASS: the format-8 census exact, format-5 and non-bundle refusals, and the size-lie-as-fact contract.

---
## `route_intake_artifact`

Route one unknown container or artefact by its bytes, never by extension: the signature table (Wwise AKPK, CRI Sofdec USM, miHoYo mhy1, UnityFS, Godot PCK and ctex, protected Unity bundles, PE, IL2CPP metadata standard and protected variants) is matched against the file head, every claim carries its signature, offset, structural checks and a declared confidence, ambiguity is a named outcome with the candidate set rather than a silent pick, the identified family's landed reader is invoked through the registry, and a custody manifest (intake-custody/1) is retained for the artefact. One file per call; trees go to census_game_tree

- Provider: `intake` · class: `read` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `invoke` | boolean | no | Invoke the identified reader (default true); false stops at identification |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
route_intake_artifact({
  "target": "<one unknown artefact file under a target root>"
})
```

Eval fixture (games-remainder suite, RUN 2026-12-19): the UnityFS bundle fixture routes with status `complete` and a single `intake_route` finding — the signature-table match carries its signature, offset, structural checks and declared confidence, and the identified family's landed reader is invoked through the registry; a ZIP fixture is recorded extension_claim 'zip' with identification outcome 'unidentified' (the table carries no ZIP family) under the intake-custody/1 manifest.

### Output and verification

An `intake_route` finding: the matched signature with its offset, the structural checks performed, and a declared confidence; ambiguity is a named outcome carrying the candidate set, never a silent pick. The identified family's landed reader is invoked through the registry unless invoke=false. An intake-custody/1 manifest is retained for the artefact. Note (suite twin-run diagnosis): the export_digest carried by this tool's retention/intake findings is NOT reproducible across identical runs (it incorporates run-specific state) — cite the route and its evidence, not that digest, as the stable record.

Verify:
- Read the signature, offset, structural checks and declared confidence — a route without its evidence is not a routing claim.
- Check the outcome vocabulary exactly: identified (with reader), ambiguous (candidate set named), or unidentified — never upgrade an unidentified outcome by hand.
- Confirm the subject hash/size in the finding match the file you handed over.
- If invoke ran, read the invoked reader's own envelope for the family facts — the route finding is the routing record, not the census.

### Near-miss neighbours — when NOT to use this tool

- **`census_game_tree (this skill)`** — fingerprints a whole tree and inventories its containers. The router takes ONE unknown file; the tree census takes the tree.
- **`intake_preflight / intake_declare (core intake skill)`** — the estate intake gate's declaration flow for corpus items. This router is byte-level family identification + reader invocation for one artefact, not a declaration or a screen.
- **`census_asset_tree (this skill)`** — classes every file in an asset tree by bundle form. For one unknown file's family identification and routing, this tool; for the tree-wide classification, that one.

### Failure modes

- A nonexistent target is a whole-call refusal coded `target_unavailable` — no route is fabricated for a file that could not be read.
- An empty argument object is refused `invalid_request`, naming the missing required `target` — the router never guesses a file.
- A file matching no signature is NOT misrouted: the answer is honest (status `partial`, the mismatch recorded in the findings; a ZIP records outcome 'unidentified'). Treating 'unidentified' as a licence to pick a reader anyway is the misuse this tool exists to prevent.
- One file per call: a tree handed here is the wrong shape — trees go to census_game_tree (this skill).

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`). route_intake_artifact 5/5 PASS: the UnityFS primary (status complete, intake_route finding, subject hash/size exact), the missing-target refusal, the wrong-format honest-partial answer, the malformed-args refusal, and the ZIP 'unidentified' boundary leg.

## Guardrails

- Preconditions: the game tree or Unity artefact is in hand and the census precedes any extraction — census claims are the record later legs verify against.
- Forbidden: claiming classification for files a standard bundle load skips without naming the skip; executing target content (census is read-only).
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the game-tree census (engine fingerprint with its evidence, per-file asset classification), the Unity media-object census, and single-bundle inspection results.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: census counts are deterministic over the same tree; fingerprint claims carry their evidence, and skipped files are named, not omitted.
- Failure output: the tool's refusal verbatim, naming the target it failed on
