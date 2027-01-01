---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity
description: >-
  Census the Unity artefacts the first games tranche did not reach: an
  Addressables catalog's address map, an IL2CPP global-metadata.dat's header
  and section table, the typetree-independent MonoBehaviour census of a *_Data
  directory and its expansion into named field values, and the AnimationClip
  census of every SerializedFile under a Unity data directory. Covers 5 fathom
  tools, each with a full section (call shape, worked example, verification,
  near-miss neighbours, failure modes). Use when a Unity title's Addressables
  catalog, IL2CPP metadata, MonoBehaviour population (headers or expanded
  field values), or AnimationClip population must be censused — after the
  games census has fingerprinted the title and located its *_Data directories.
  Trigger keywords: census_addressables, census_il2cpp_metadata,
  census_unity_monobehaviours, census_unityfs_clips,
  expand_unity_monobehaviours, Addressables catalog, global-metadata.dat,
  MonoBehaviour census, UnityFS clips, AnimationClip census.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_addressables
    - census_il2cpp_metadata
    - census_unity_monobehaviours
    - census_unityfs_clips
    - expand_unity_monobehaviours
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Unity census — Addressables, IL2CPP metadata, MonoBehaviours, UnityFS clips

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The deep Unity census. The sibling games-census skill establishes what a title is (engine fingerprint, asset classes, media totals, one bundle's layout); these five tools go inside the Unity structures those claims point at — the Addressables catalog, the IL2CPP metadata header, the MonoBehaviour population and its field values, and the AnimationClip curve population. The ordering discipline is census-before-expansion: headers and identities first, field values only against layouts the title itself ships. Honesty note, stated once for the whole skill: in the RUN games-remainder suite, census_unity_monobehaviours, census_unityfs_clips, and expand_unity_monobehaviours are proven on the harvested data directory, while census_addressables and census_il2cpp_metadata are CONTRACT-ONLY — no catalog or metadata fixture exists, so the run proved their refusal contracts and this skill claims nothing more for them.

## The workflow — how the family composes

1. **Games census first** (sibling skill `ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-games`): `census_game_tree` for the title's fingerprint and `census_unity_media_objects` for the *_Data directory's media totals. These five tools answer to those claims.
2. **`census_addressables`** on the *_Data directory when the title ships Addressables: the address map comes from the catalog file alone (catalog.bin v2 or catalog.json) — no bundle is opened. A directory with no catalog directly inside it refuses by name; that refusal is the answer, not an obstacle.
3. **`census_il2cpp_metadata`** on the one global-metadata.dat FILE (never a directory): header, 31-section table, string-pool and image/assembly/type counts with their in-document cross-checks. A repacked (vendor-protected) metadata refuses here — it routes to `decode_protected_metadata` (protected-unity skill) first, and only the reconstructed standard file comes back here.
4. **`census_unity_monobehaviours`** before any expansion: headers and MonoScript identities from raw payloads, counts by script class, unresolved/null references and anomalies named. Its counts are the contract step 5 is checked against.
5. **`expand_unity_monobehaviours`** when field values are the deliverable: layouts reconstructed from the directory's Managed DLLs, exact-consumption decoding, not_recovered classes named. Status `partial` is the honest shape when shipped classes have no instances.
6. **`census_unityfs_clips`** for the AnimationClip population: the coverage ledger accounts every clip (measured / no-keyframe / unsupported / failed-with-reason / excluded-by-selection); a bare path_id shared across files is refused as ambiguous — select by file + path_id.

Routing: a file handed to a directory census refuses `invalid_request` — change the target shape, not the tool. A missing target refuses `target_unavailable` and fabricates nothing.

## `census_addressables`

Census a Unity Addressables content catalog (catalog.bin BinaryStorageBuffer version 2, or the Addressables 1.x catalog.json): the address map from every key to its resource locations — primary key, internal id, provider, resource type, dependencies, and AssetBundleRequestOptions (bundle name, hash, CRC, size) where the catalog carries them. Only the catalog file is read; no bundle is opened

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
census_addressables({
  "target": "<Unity *_Data dir under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the harvested Fixture_Data directory. CONTRACT EVAL: no Addressables catalog fixture (catalog.bin / catalog.json) exists, so the graded contract is the probed refusal — the call refuses `artifact_integrity_mismatch`, naming that no catalog.bin or catalog.json sits directly inside the directory. The address-map happy path is NOT proven by this run and is not claimed here.

### Output and verification

The Addressables address map read from the catalog file alone (catalog.bin BinaryStorageBuffer version 2, or the Addressables 1.x catalog.json): every key to its resource locations — primary key, internal id, provider, resource type, dependencies, and AssetBundleRequestOptions (bundle name, hash, CRC, size) where the catalog carries them. No bundle is opened.

Keys are not assumed to be strings (the Dec-5 fill's typed-keys follow-on, TOOLING-GAP-250-1; fathom main, `addressables.rs`): the JSON catalog's key buffer (`m_KeyDataString`) carries each key as a SerializationUtilities ObjectType tag plus payload, and the reader keeps keys as typed JSON values with the runtime type named per key (`key_type`, e.g. `System.Int32`), so a location's primary and dependency keys surface exactly the values the catalog carries.

Verify:
- Confirm which catalog form was read (binary v2 vs JSON) before citing any entry — the two forms are the only accepted inputs.
- Reconcile map entries against the catalog's own key set; an address with no catalog entry behind it is not a finding.
- A refusal naming a missing catalog is a complete result for a catalog-less directory — do not route around it by opening bundles.

### Near-miss neighbours — when NOT to use this tool

- **`census_game_tree (games census skill)`** — fingerprints the whole tree and inventories containers; it does not read an Addressables catalog's address map.
- **`inspect_unity_bundle (games census skill)`** — one bundle's internal layout. The catalog's bundle references (name/hash/CRC/size) are this tool; bundle internals are that one.
- **`census_unity_monobehaviours (this skill)`** — the MonoBehaviour population of the same *_Data directory. Addressables keys and locations are this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no catalog fixture exists, so only the missing-catalog refusal (`artifact_integrity_mismatch`) is proven — the address-map output above is the schema/SPEC contract, not run evidence.
- A file that is neither catalog form refuses by name: 'catalog is neither a version-2 binary catalog nor a JSON catalog'.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_addressables 4/4 PASS: the missing-catalog refusal contract on a catalog-less data directory, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no Addressables catalog fixture exists, so no address map was produced in the run — the happy path is unproven and this skill does not claim it.

### Addendum 2026-12-20 — happy path PROVEN; counting bases pinned (TOOLING-GAP-250-1 cured)

The CONTRACT-ONLY verdict above stands as the 2026-12-19 record
and is superseded for the happy path by this dated addendum
(hero-review rule 13: the correction is written into the record
that carried the original verdict). Under **fathom 0.9.12** the
rung **succeeds** on a real catalog whose key data carries
non-string tags — the tag-4 refusal of TOOLING-GAP-250-1 does
not fire. Proven on Succubus Successor (Unity 2022.3.62f2 Mono;
closure census of record, hatch
`~/workspace/pixel-art-re-20261220/succubus-successor-delilahs-juicy-journey/CLOSURE.md`
§4d; seat artefact `fathom/census_addressables.json`, sha256
`62e7ae82…`): locator `AddressablesMainContentCatalog`, build
hash `a490360dbf2566de000bf411cb002454`, catalog sha256
`c7bd0168…` — **268 keys, 150 locations, 34 resource types,
4 provider ids** (AssetBundleProvider 32, BundledAssetProvider
79, LegacyResourcesProvider 36, unscoped 3).

**Counting-basis discipline (the reason this addendum exists).**
The same catalog was censused in-lane from its JSON surface in
RECORD #250 as **128 internal ids**, and the two figures were
nearly litigated as a disagreement. They are three different
bases, and every Addressables figure must name its basis:

| Basis | What it counts | This catalog |
|---|---|---|
| keys | every entry in the catalog's key set (typed keys, not only strings) | **268** |
| locations | every resource-location entry across all keys | **150** |
| distinct internal ids | distinct `internal_id` values among the locations | **128** |

A keys figure compared against an internal-ids figure is a
counting-basis delta, not a discrepancy — reconcile by naming
the bases, never by averaging, picking the larger, or
re-running until the numbers agree. The same discipline
applies to the sibling counts a lane meets beside this rung
(e.g. a typedef row count vs an ECMA-335 table count, where
title/pseudo rows are the delta). Resource types (34) and
provider ids (4) are their own bases and are cited as such.

---
## `census_il2cpp_metadata`

Single-file census of one IL2CPP global-metadata.dat: header magic and version, the 31-section table with offsets and sizes, the string-pool count, and the image / assembly / type-definition counts — the last two proven in-document by cross-checks (image type counts sum to the type-definition count; assembly reference counts sum to the referenced-assemblies table). Header data only, no method-body claims. A transformed metadata or a version outside the proven layouts (29, 30, 31) refuses by name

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
census_il2cpp_metadata({
  "target": "<one global-metadata.dat file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the harvested Fixture_Data DIRECTORY. CONTRACT EVAL: no global-metadata.dat fixture exists, so the graded contract is the probed refusal set — a directory target is not a file, and the file-target stand-in refuses `truncated` ('metadata file is 39 bytes, shorter than the 256-byte header'). The section-table happy path is NOT proven by this run and is not claimed here.

### Output and verification

Single-file header census of one IL2CPP global-metadata.dat: header magic and version, the 31-section table with offsets and sizes, the string-pool count, and the image / assembly / type-definition counts — the last two cross-checked in-document (image type counts sum to the type-definition count; assembly reference counts sum to the referenced-assemblies table). Header data only; no method-body claims. Proven layouts are versions 29, 30, 31.

Verify:
- Check the two in-document cross-checks (image type counts vs type-definition count; assembly references vs the referenced-assemblies table) before citing any count.
- Cite the metadata version with every count — layouts outside 29/30/31 are refused by name, not approximated.
- Header facts only: never extend this census into method-body or string-content claims.

### Near-miss neighbours — when NOT to use this tool

- **`decode_protected_metadata (protected-unity skill)`** — inverts the vendor-protected repack into a standard v29 metadata file. A standard metadata file's header census is this tool; a repacked file refuses here and routes there.
- **`census_il2cpp_crypto (games pack, sibling lane)`** — the IL2CPP crypto census. The metadata header/section census is this tool.
- **`census_unity_monobehaviours (this skill)`** — MonoBehaviour headers of a *_Data directory. The metadata file's own header census is this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no global-metadata.dat fixture exists, so only the refusal contracts are proven (directory target; sub-header-size file refused `truncated`). The section-table output above is the contract, not run evidence.
- A transformed metadata or a version outside the proven layouts (29, 30, 31) refuses by name — never force-fit through a neighbouring layout.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_il2cpp_metadata 4/4 PASS: the directory-target and truncated-file refusal contracts, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no global-metadata.dat fixture exists, so no section table was produced in the run — the happy path is unproven and this skill does not claim it.

---
## `census_unity_monobehaviours`

Typetree-independent MonoBehaviour census of a Unity *_Data directory: MonoBehaviour headers and MonoScript identities parsed from raw object payloads (shipped builds disable type trees, so no typetree is consulted), counts by script class (assembly, namespace, class), per-file totals, and unresolved script references, null script references, and header anomalies named, never dropped. UnityFS bundles (data.unity3d) are censused node by node; LZMA blocks-info bundles are decoded by the in-tree LZMA1 decoder. Script field payloads are counted in bytes, not expanded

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
census_unity_monobehaviours({
  "target": "<Unity *_Data dir under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the harvested Fixture_Data directory — the call succeeds with status `complete` and findings kind `unity_monobehaviour_census`, coverage matching the probed run exactly. This is a real happy-path proof, not a contract eval.

### Output and verification

Typetree-independent MonoBehaviour census of a Unity *_Data directory: MonoBehaviour headers and MonoScript identities parsed from raw object payloads (shipped builds disable type trees, so no typetree is consulted), counts by script class (assembly, namespace, class), per-file totals, and unresolved script references, null script references, and header anomalies named, never dropped. UnityFS bundles (data.unity3d) are censused node by node; LZMA blocks-info bundles are decoded by the in-tree LZMA1 decoder. Script field payloads are counted in bytes, not expanded.

Verify:
- Reconcile per-file totals and by-class counts against the directory's SerializedFiles — the census is the contract the expansion verb is checked against.
- Read the unresolved / null script references and header anomalies by name: they bound what expand_unity_monobehaviours can promise.
- Payload byte counts are not field values — do not cite a payload size as a decoded field.

### Near-miss neighbours — when NOT to use this tool

- **`expand_unity_monobehaviours (this skill)`** — expands the same population into named field values against Managed-DLL layouts. Headers, identities, and counts are this tool; field values are that one.
- **`census_unity_media_objects (games census skill)`** — the media-object population (audio/animation/texture/video) of the same directory. Script behaviours are this tool.
- **`extract_unity_payloads (games extraction skill)`** — object-level payload documents, including type-tree-decoded MonoBehaviours where a tree exists. The typetree-independent header census is this tool.

### Failure modes

- The target must be a *_Data DIRECTORY: handed a file, the call refuses `invalid_request` ('target … is not a directory') and emits no partial census.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_unity_monobehaviours 4/4 PASS: the happy-path census of the harvested data directory (status complete, unity_monobehaviour_census finding, coverage exact), the file-target refusal, the missing-target refusal, and the malformed-args refusal.

---
## `census_unityfs_clips`

Census the AnimationClips of every SerializedFile under a Unity data directory as one pipeline (UnityFS bundle -> SerializedFile -> object table -> AnimationClip curves): a coverage ledger in which every object is retained per class with byte totals and every clip is accounted as measured, no-keyframe, unsupported (compressed-rotation only), failed with a named reason, or excluded by the optional file / path_id selection (a bare path_id held by clips in several files is refused as ambiguous); per-clip curve accounting distinguishes held / stepped / continuous legacy curves from packed muscle lanes (streamed / dense / constant / discrete) with the lane account checked against the binding table, plus the Phase 08 clipstats classes (constant / stepped / two-key / per-frame / sparse), tangent classes, hold segments and moving curves. The envelope's complete flag states coverage only (every source parsed, no object table truncated) and is never claimed over zero examined objects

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
census_unityfs_clips({
  "target": "<Unity data dir under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the harvested Fixture_Data directory — the call succeeds and its coverage fields match the probed run exactly. This is a real happy-path proof, not a contract eval.

### Output and verification

The AnimationClips of every SerializedFile under a Unity data directory, censused as one pipeline (UnityFS bundle → SerializedFile → object table → AnimationClip curves): a coverage ledger in which every object is retained per class with byte totals and every clip is accounted as measured, no-keyframe, unsupported (compressed-rotation only), failed with a named reason, or excluded by the optional file / path_id selection. Per-clip curve accounting distinguishes held / stepped / continuous legacy curves from packed muscle lanes (streamed / dense / constant / discrete), with the lane account checked against the binding table.

Verify:
- Read the coverage ledger class by class: retained objects and per-clip dispositions must account for every AnimationClip the directory holds.
- A bare path_id held by clips in several files is refused as ambiguous — select by file + path_id, never by guessing.
- Unsupported (compressed-rotation only) and failed-with-reason clips are dispositions, not gaps to smooth over in a count.

### Near-miss neighbours — when NOT to use this tool

- **`census_unity_media_objects (games census skill)`** — counts the directory's AnimationClips among its media totals. The clip-internal curve accounting is this tool.
- **`extract_unity_payloads (games extraction skill)`** — emits AnimationClip curve documents as files. The read-only clip census and its ledger are this tool.
- **`census_animator_graph / census_animator_states (games pack, sibling lane)`** — Animator controller graphs and states. Raw AnimationClip curves are this tool.

### Failure modes

- The target must be a DIRECTORY: handed a file, the call refuses `invalid_request` ('target … is not a directory').
- A bare path_id selection matching clips in several files is refused as ambiguous rather than silently picking one.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_unityfs_clips 4/4 PASS: the happy-path clip census of the harvested data directory (coverage ledger exact against the probed run), the file-target refusal, the missing-target refusal, and the malformed-args refusal.

---
## `expand_unity_monobehaviours`

Expand the MonoBehaviours of a Unity *_Data directory into named field values: each MonoScript class's serialized layout is reconstructed from the directory's Managed DLLs (ECMA-335 metadata), and every MonoBehaviour payload is decoded against its class layout. Decoding consumes exactly the payload byte count or the object is refused by named construct and counted — never a partial decode, never a silent drop. Per-object value digests, per-class reconstructed trees with skipped fields named, and refusals by construct are reported. Script classes that ship with the title but have no instance in the expanded files are reported not_recovered by name, never silently absent and never given invented values. With the optional layout_variants argument, a named class is decoded under a registered measured layout variant (a stream layout that departs from the class's shipped DLL declaration) instead of the DLL layout; a variant applies only when named here, never by inference

- Provider: `unity` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `layout_variants` | array | no | Per-class layout variants to decode under, each "Namespace.Class=variant-name"; registered: TMPro.TextMeshProUGUI=2018-count-only-text-info |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
expand_unity_monobehaviours({
  "target": "<Unity *_Data dir under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the harvested Fixture_Data directory — the call succeeds with status `partial` and findings kind `unity_monobehaviour_expansion`, coverage matching the probed run exactly. The partial status is the honest shape: classes with no instance in the expanded files are reported not_recovered by name.

### Output and verification

The MonoBehaviours of a Unity *_Data directory expanded into named field values: each MonoScript class's serialized layout is reconstructed from the directory's Managed DLLs (ECMA-335 metadata), and every MonoBehaviour payload is decoded against its class layout. Decoding consumes exactly the payload byte count or the object is refused by named construct and counted — never a partial decode, never a silent drop. Per-object value digests, per-class reconstructed trees with skipped fields named, and refusals by construct are reported; script classes that ship with the title but have no instance in the expanded files are reported not_recovered by name. The optional `layout_variants` argument steers ambiguous layouts.

Verify:
- Check each object's value digest and exact-consumption: an object that did not consume its payload exactly is a named refusal, not a decoded value.
- Read the not_recovered class list — a shipped class with no instance is reported, and its absence from the values is by name, not by silence.
- Carry the `partial` status: expansion coverage is bounded by the classes the directory's DLLs and instances actually supply.

### Dec-5 fills carried by this rung

Three landed capabilities from the 2026-12-05 tooling-gaps tranche live inside this expander (fathom main, `unity_expand.rs` / `unity_odin.rs`); cite them by these shapes, not by the briefs that commissioned them:

- **Odin payloads decode inline.** When an expanded object is a Sirenix Odin `SerializationData` with `SerializedFormat` 0 (Binary), the expander parses the `SerializedBytes` stream and replaces the byte array with `{"@odin": <tree>, "byte_len": n}`. The reader was written from Sirenix's own `BinaryDataReader`, decompiled from a shipped title's `Sirenix.Serialization.dll`. As implemented: only the Binary format takes this route (JSON and Nodes formats surface through their ordinary fields); primitive arrays carry no element type in the stream, so they are reported as counted raw bytes (hex), never reinterpreted; floats are emitted in the canonical `{"@r4": hex}` / `{"@r8": hex}` form; the reader refuses loudly — never a partial tree — on truncation, an unregistered type id, a misplaced marker, a duplicate member name, or trailing bytes (bounds: depth 128, 1,000,000 entries).
- **PlayMaker byte-enums widen to the int slot.** An enum field of a reference type occupies the 4-byte int slot in the stream whatever its managed underlying width (u1/i1/u2/i2 are widened); inside value types an enum keeps its underlying width, like a byte. Corpus-proven on GoblinMaster: PlayMaker's `FsmTransition` link enums are `: byte` in the shipped PlayMaker.dll but int32 in the stream — the underlying-width reading desynchronised every transition-carrying PlayMakerFSM (140 of 176 objects) into a downstream bool refusal; with the widening all 176 consume exactly. Enums with an 8-byte underlying type are untouched (no corpus instance).
- **Value types pad to their 4-rounded size (MagicaCloth2).** A value type's serialized size is its packed field size rounded up to a multiple of 4, as a field and as an array element alike. Corpus-proven on BDSM Oasis: MagicaCloth2's `VertexAttribute` — a struct carrying a single byte flag — occupies a 4-byte slot per element in `SelectionData.attributes`; read packed it desynchronised the stream into the bool that follows, under-reading by exactly 3 bytes per attribute element.

### Near-miss neighbours — when NOT to use this tool

- **`census_unity_monobehaviours (this skill)`** — headers, identities, and counts for the same population, typetree-independent. Run it first; expand when field values are the deliverable.
- **`extract_unity_payloads (games extraction skill)`** — its MonoBehaviour route decodes against a present (or cache-borrowed) type tree. This tool reconstructs layouts from the Managed DLLs instead — choose by which evidence the title ships.

### Failure modes

- An object whose decode does not consume exactly its payload bytes is refused by named construct and counted — never partially decoded, never silently dropped.
- The target must be a *_Data DIRECTORY: handed a file, the call refuses `invalid_request` ('target … is not a directory').
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). expand_unity_monobehaviours 4/4 PASS: the happy-path expansion of the harvested data directory (status partial, unity_monobehaviour_expansion finding, coverage exact), the file-target refusal, the missing-target refusal, and the malformed-args refusal.

## Guardrails

- Preconditions: the games census has fingerprinted the title and located its *_Data directories, and the artefact in hand matches the chosen tool (Addressables catalog, global-metadata.dat, *_Data directory, or SerializedFiles).
- Forbidden: claiming MonoBehaviour field values from the header census — expansion is its own tool and its own rung; treating a typetree-independent read as a typed decode.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the Unity censuses: the Addressables address map, the IL2CPP metadata header/section table, the MonoBehaviour census and its named-field expansion, and the AnimationClip census.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: census counts are deterministic over the same artefacts; expanded field values come only from the expansion tool, never inferred from headers.
- Failure output: the tool's refusal verbatim, naming the target it failed on
