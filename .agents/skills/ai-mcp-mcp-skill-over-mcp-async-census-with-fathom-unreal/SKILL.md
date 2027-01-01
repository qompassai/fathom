---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unreal
description: >-
  Census Unreal Engine artefacts with fathom's read-side Unreal tools: one
  .uasset package's summary map and export property payloads, one Zen
  (IoStore) package through the shared export core, one .utoc container's
  chunk directory, one .pak archive's SHA-1-verified index, and recovery of a
  .usmap Zen schema from a shipping executable's reflection data. Covers 6
  fathom tools, each with a full section (call shape, worked example,
  verification, near-miss neighbours, failure modes). Use when an Unreal
  title's packages, Zen/IoStore containers, or paks must be censused — a
  package's map or property payloads read, a Zen package walked with or
  without a schema, a container's chunk directory read, a pak's index
  verified, or a .usmap schema recovered from the shipping executable. Trigger
  keywords: census_uasset, census_zen_package, inspect_iostore_container,
  inspect_uasset_package, inspect_unreal_pak, recover_zen_schema, uasset, Zen
  package, IoStore, utoc, unreal pak, usmap, schema recovery.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_uasset
    - census_zen_package
    - inspect_iostore_container
    - inspect_uasset_package
    - inspect_unreal_pak
    - recover_zen_schema
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Unreal census — uasset packages, Zen packages, IoStore containers, paks, schema recovery

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The Unreal census, in container order: loose packages first, then the IoStore world (.utoc container → Zen package → the schema its unversioned streams need), then the legacy pak. Two tools share one package on purpose — `inspect_uasset_package` is the map (name table, imports, exports; property data out of scope by design) and `census_uasset` is the payloads — and `census_zen_package` feeds the same export-data core through the Zen header/name/export walk. Honesty note, stated once for the whole skill: in the RUN games-remainder suite every tool here is CONTRACT-ONLY — no .uasset, Zen-package, .utoc, .pak, or PE fixture exists, so the run proved their refusal contracts (package magic, header validation, .utoc target, pak footer, no-MZ) and this skill claims nothing more for them.

## The workflow — how the family composes

1. **Loose packages — map before payloads:** `inspect_uasset_package` first (name table, import map, export map with resolved classes and serial sizes), then `census_uasset` for the per-export tagged property streams. A file without the package magic (C1 83 2A 9E) refuses `unsupported_target` in both — that refusal is the contract, not a parse to coax.
2. **IoStore flow:** `inspect_iostore_container` on the .utoc (header facts for any TOC version; the full chunk directory only at version 8 — directory index and hash-lookup table recorded, not interpreted) → `census_zen_package` per Zen package (header, name map, export map, export-bundle walk into the shared export core).
3. **Schema discipline:** without a `schema`, a Zen package's unversioned streams are classified and counted, never decoded. When unversioned values are the deliverable, recover the schema first — `recover_zen_schema` on the shipping executable (static analysis only, the binary is never executed; unresolvable owners excluded by name; the emitted schema.usmap is re-parsed whole before it is claimed) — then re-run `census_zen_package` with `schema` (and `class_overrides` where a class must be pinned). A schema that does not parse refuses the whole call; a payload disagreeing with it is a named `schema_mismatch`, never a partial decode.
4. **Legacy paks:** `inspect_unreal_pak` verifies footer + index SHA-1 and every entry's stored bytes before any extraction is planned. Encrypted entries without an `encryption_key` are reported, never decrypted and never key-hunted by this tool — candidate hunting is `scan_key_candidates` (extraction skill), and it reports fingerprints, not keys.

Routing: every refusal here is whole-call and by name (magic, header validation, target shape) — a refused census fabricates nothing, and the next step is a correct target, never a looser reading of the same bytes.

## `census_uasset`

Census one Unreal .uasset package's export payloads (UE5 layout): per-export tagged property streams in the complete-type-name form with scalar, name, enum, object-index, scalar-array and known-layout struct values decoded, AssetImportData JSON-string payloads validated, native payload tails counted per export, and MetaData maps counted as a named residue

- Provider: `unreal` · class: `read` ·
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
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_uasset({
  "target": "<one Unreal .uasset file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in. CONTRACT EVAL: no Unreal .uasset fixture exists, so the graded contract is the probed package-magic refusal — `unsupported_target`, 'target lacks the uasset package magic (C1 83 2A 9E)'. The property-stream happy path is NOT proven by this run and is not claimed here.

### Output and verification

One Unreal .uasset package's export payloads (UE5 layout): per-export tagged property streams in the complete-type-name form with scalar, name, enum, object-index, scalar-array and known-layout struct values decoded, AssetImportData JSON-string payloads validated, native payload tails counted per export, and MetaData maps counted as a named residue.

Verify:
- Check the named residue: native payload tails and MetaData maps are counted, not decoded — do not cite them as property values.
- Validate AssetImportData claims against the validated JSON payload, not the raw string.
- Reconcile per-export streams against inspect_uasset_package's export map for the same file.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_uasset_package (this skill)`** — the package summary: name table, import map, export map. Run it first; property payloads are this tool.
- **`census_zen_package (this skill)`** — Zen packages feed the same export-data core through their own header/name/export walk. Loose .uasset payloads are this tool.
- **`extract_unreal_cooked_values (Unreal extraction skill)`** — cooked values out of IoStore ExportBundleData chunks as one JSON document. Loose-package property streams are this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no .uasset fixture exists, so only the package-magic refusal (`unsupported_target`) is proven. The property-stream output above is the contract, not run evidence.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_uasset 4/4 PASS: the package-magic refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no .uasset fixture exists, so no property stream was decoded in the run — the happy path is unproven and this skill does not claim it.

---
## `census_zen_package`

Census one Unreal Zen (IoStore) package (zen-package/1): the offset-table-first header, the name map (big-endian length table, UTF-16-flagged names), the export map and the export-bundle walk, feeding the shared export-data core — tagged property streams decode through the same payload rung as census_uasset; unversioned property streams are classified and counted when no schema is given, and decoded against an operator-supplied .usmap schema (optional `schema` path, optional `class_overrides` map of export name to schema class) when one is: a schema that does not parse refuses the whole call, and a payload that disagrees with the schema is a named schema_mismatch refusal, never a partial decode

- Provider: `unreal` · class: `read` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `class_overrides` | object | no | Optional map of export name to schema class name, taking precedence over export-map and name-prefix class resolution |
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `schema` | string | no | Optional .usmap schema path under a configured target root; enables unversioned-stream decoding |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_zen_package({
  "target": "<one Zen (IoStore) package under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): the primary eval's target was a JSON verdict file — a non-package input. CONTRACT EVAL: no Zen package fixture exists, so the graded contract is the probed refusal — the header does not validate under the proven zen-package/1 layout (`artifact_integrity_mismatch`). The package-walk happy path is NOT proven by this run and is not claimed here.

### Output and verification

One Unreal Zen (IoStore) package (zen-package/1) censused: the offset-table-first header, the name map (big-endian length table, UTF-16-flagged names), the export map and the export-bundle walk, feeding the shared export-data core — tagged property streams decode through the same payload rung as census_uasset. Unversioned property streams are classified and counted when no schema is given, and decoded against an operator-supplied .usmap schema (optional `schema` path, optional `class_overrides` map of export name to schema class) when one is supplied.

Verify:
- State whether a schema was supplied: without one, unversioned streams are classified and counted, NOT decoded — never cite a classification as a decoded value.
- Reconcile the export-bundle walk against the export map; a bundle entry with no export behind it is a finding, not a rounding note.
- UTF-16-flagged names must be read with their flag — a name cited from the wrong decoding is a wrong name.

### Near-miss neighbours — when NOT to use this tool

- **`census_uasset (this skill)`** — loose .uasset export payloads through the shared core. Zen packages enter that core through this tool's own header/name/export walk.
- **`recover_zen_schema (this skill)`** — recovers the .usmap schema from a shipping executable's reflection data. The schema is consumed here (the `schema` argument); it is produced there.
- **`inspect_iostore_container (this skill)`** — the .utoc container's chunk directory. One package's internals are this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no Zen package fixture exists, so only the header-validation refusal (`artifact_integrity_mismatch`) is proven. The package-walk output above is the contract, not run evidence.
- A supplied schema that does not parse refuses the WHOLE call; a payload that disagrees with a parsed schema is a named `schema_mismatch` refusal — never a partial decode.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_zen_package 4/4 PASS: the header-validation refusal contract on a non-package input, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no Zen package fixture exists, so no package was walked in the run — the happy path is unproven and this skill does not claim it.

---
## `inspect_iostore_container`

Census one Unreal IoStore container (.utoc): the header facts for any TOC version, and for version 8 the full chunk directory — chunk and block counts, the compression method table, per-type chunk counts, the directory index mount point, and the retained chunk list export. The directory index entries and the hash-lookup table are recorded, not interpreted

- Provider: `unreal` · class: `read` ·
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
inspect_iostore_container({
  "target": "<one Unreal IoStore .utoc file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in. CONTRACT EVAL: no IoStore .utoc fixture exists, so the graded contract is the probed refusal — `unsupported_target`, 'IoStore tools expect a .utoc target'. The chunk-directory happy path is NOT proven by this run and is not claimed here.

### Output and verification

One Unreal IoStore container (.utoc) censused: the header facts for any TOC version, and for version 8 the full chunk directory — chunk and block counts, the compression method table, per-type chunk counts, the directory index mount point, and the retained chunk list export. The directory index entries and the hash-lookup table are recorded, not interpreted.

Verify:
- State the TOC version with every fact: the full chunk directory is a version-8 claim; other versions yield header facts only.
- Directory index entries and the hash-lookup table are recorded, not interpreted — do not cite them as resolved file paths or verified hashes.
- Reconcile chunk/block counts against the compression method table before routing an extraction.

### Near-miss neighbours — when NOT to use this tool

- **`extract_iostore_chunks (Unreal extraction skill)`** — writes chunk payloads out of the container's paired .ucas, BLAKE3-verified. The read-only container census is this tool; inspect first.
- **`census_zen_package (this skill)`** — one Zen package inside the IoStore world: its header, name map, export map. The container's chunk directory is this tool.
- **`inspect_unreal_pak (this skill)`** — the legacy .pak archive census. IoStore .utoc containers are this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no .utoc fixture exists, so only the .utoc-target refusal (`unsupported_target`) is proven. The chunk-directory output above is the contract, not run evidence.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_iostore_container 4/4 PASS: the .utoc-target refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no IoStore .utoc fixture exists, so no chunk directory was produced in the run — the happy path is unproven and this skill does not claim it.

---
## `inspect_uasset_package`

Census one Unreal .uasset package summary: the name table, import map (class package, class, name), and export map (objects with resolved classes and serial sizes) under the two corpus-proven summary layouts. Property data is out of scope by design

- Provider: `unreal` · class: `read` ·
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
inspect_uasset_package({
  "target": "<one Unreal .uasset file under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in. CONTRACT EVAL: no Unreal .uasset fixture exists, so the graded contract is the probed package-magic refusal — `unsupported_target`, 'target lacks the uasset package magic (C1 83 2A 9E)'. The summary happy path is NOT proven by this run and is not claimed here.

### Output and verification

One Unreal .uasset package's summary census: the name table, the import map (class package, class, name), and the export map (objects with resolved classes and serial sizes), under the two corpus-proven summary layouts. Property data is out of scope by design — this is the package's map, not its payloads.

Verify:
- Resolve export classes against the import map before citing them — an unresolved class index is a gap, not a class name.
- Property values are out of scope here by design: route value questions to census_uasset, never infer them from serial sizes.
- Cite which summary layout the package validated under when the census enters a record.

### Near-miss neighbours — when NOT to use this tool

- **`census_uasset (this skill)`** — the same package's export PAYLOADS: tagged property streams decoded per export. Summary maps are this tool; property data is that one.
- **`census_zen_package (this skill)`** — a Zen (IoStore) package's header/name/export census. Loose .uasset packages are this tool.
- **`inspect_unreal_pak (this skill)`** — a .pak archive's verified index census. A single package file is this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no .uasset fixture exists, so only the package-magic refusal (`unsupported_target`) is proven. The summary output above is the contract, not run evidence.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_uasset_package 4/4 PASS: the package-magic refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no .uasset fixture exists, so no package summary was produced in the run — the happy path is unproven and this skill does not claim it.

---
## `inspect_unreal_pak`

Unreal Engine pak (versions 11 and 12) census: footer and index SHA-1 verification, full-directory paths, encoded-entry decode cross-checked against data-area headers, stored-byte SHA-1 verification for every entry; with the optional encryption_key (hex or base64) an encrypted index and encrypted entries are decrypted and held to the same SHA-1 gates; without one, encrypted entries are reported, never decrypted

- Provider: `unreal` · class: `read` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `encryption_key` | string | no | Optional pak encryption key: 64 hexadecimal characters (0x prefix accepted) or base64 for 32 bytes |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
inspect_unreal_pak({
  "target": "<one Unreal .pak file (v11/v12) under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in. CONTRACT EVAL: no Unreal .pak fixture exists, so the graded contract is the probed footer refusal — `unsupported_target`, 'file too small to carry a pak footer'. The verified-index happy path is NOT proven by this run and is not claimed here.

### Output and verification

Unreal Engine pak (versions 11 and 12) census: footer and index SHA-1 verification, full-directory paths, encoded-entry decode cross-checked against data-area headers, and stored-byte SHA-1 verification for every entry. With the optional `encryption_key` (hex or base64) an encrypted index and encrypted entries are decrypted and held to the same SHA-1 gates; without one, encrypted entries are reported, never decrypted.

Version 9 paks (the Dec-5 pak9 fold-in; fathom main, `unreal.rs`) are read through their 222-byte footer: a 16-byte encryption GUID and the encrypted-index flag ahead of the magic, then the 204-byte layout plus one extra byte between the index SHA-1 and the five compression-method name slots. The footer is located by scanning the file tail for the magic, because the fixed 204-byte window lands one byte short of this build's magic. A v9 index is the legacy record layout with two writer quirks: the per-entry record carries the compression block size BEFORE the encrypted flag (the version 5 record carries them the other way round), and the block-size field is stored shifted left by 8 — the reader shifts it back in both the index record and its data-area twin. The census reports this layout as `index_layout: legacy_v9`. Proven against the corpus's Project_Ark title (UE 4.25), whose index SHA-1 verifies and whose 65,895 entries hash-verify in full.

Verify:
- Read the SHA-1 gates per entry: footer/index verification and per-entry stored-byte verification are separate claims — cite which passed.
- Encrypted entries without a key are reported as encrypted, full stop: never describe them as verified content.
- Cross-check encoded entries against their data-area headers; a mismatch is an integrity finding, not a variant.

### Near-miss neighbours — when NOT to use this tool

- **`extract_unreal_pak (Unreal extraction skill)`** — writes the pak's verified payloads to files. The read-only verified census is this tool; inspect first.
- **`scan_key_candidates (Unreal extraction skill)`** — hunts AES-256 key candidates in a binary and can verify one against a pak. This tool consumes an operator-supplied key; it never hunts one.
- **`inspect_iostore_container (this skill)`** — the IoStore .utoc container census — the newer container family. Legacy .pak archives are this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no .pak fixture exists, so only the footer refusal (`unsupported_target`) is proven. The verified-index output above is the contract, not run evidence.
- An encrypted version 9 index refuses by name: no fixture establishes its hash convention, so the reader does not guess one.
- A version other than 9 in a 222-byte footer refuses by name ('pak version … in a 222-byte footer is not implemented (supported: 9)'); versions other than 11/12 in the 204-byte footer and other than 5 in the 45-byte footer refuse the same way.
- Without an encryption_key, encrypted entries are reported, never decrypted — and never key-hunted by this tool.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_unreal_pak 4/4 PASS: the footer refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no Unreal .pak fixture exists, so no pak index was verified in the run — the happy path is unproven and this skill does not claim it.

---
## `recover_zen_schema`

Recover the Zen unversioned-property schema (.usmap) of one Unreal Engine Windows shipping executable from its own static reflection registration data (class records, lazy-getter descriptor entries, struct and enum descriptors), written as schema.usmap into an output directory under a target root. Static analysis only: the target is read as bytes and never executed. The lazy-construction helper is discovered from the getter census, never assumed; owners whose super struct or property types cannot be resolved from the binary are excluded from the schema and reported by name, never guessed; the emitted schema is re-parsed whole before it is claimed

- Provider: `unreal` · class: `observe` ·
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
recover_zen_schema({
  "output_dir": "<output dir under a target root>",
  "target": "<Unreal Engine Windows shipping executable under a target root>"
})
```

Suite call args (games-remainder, RUN 2026-12-19): target was the unity-nonbundle text stand-in with an output_dir. CONTRACT EVAL: no PE fixture exists, so the graded contract is the probed refusal — `unsupported_target`, 'target is not recoverable: not a PE image (no MZ signature)'. The schema-recovery happy path is NOT proven by this run and is not claimed here.

### Output and verification

The Zen unversioned-property schema (.usmap) of one Unreal Engine Windows shipping executable, recovered from its own static reflection registration data (class records, lazy-getter descriptor entries, struct and enum descriptors) and written as schema.usmap into the output directory. Static analysis only: the target is read as bytes and never executed. The lazy-construction helper is discovered from the getter census, never assumed; owners whose super struct or property types cannot be resolved from the binary are excluded from the schema and reported by name, never guessed; the emitted schema is re-parsed whole before it is claimed.

Verify:
- Read the excluded-owners list: an owner excluded by name is a bounded schema, and consumers must not assume its properties decode.
- The schema is claimed only after the emitted .usmap re-parses whole — cite that re-parse, not the write.
- Static analysis only: any workflow step that would execute the target binary is outside this tool's contract.

### Near-miss neighbours — when NOT to use this tool

- **`census_zen_package (this skill)`** — consumes a .usmap through its `schema` argument to decode unversioned streams. The schema's recovery from an executable is this tool.
- **`convert_unreal_cooked_spec / extract_unreal_cooked_values (Unreal extraction skill)`** — the other .usmap consumers (schema / class_overrides arguments) on the IoStore side. Schema recovery is this tool.

### Failure modes

- CONTRACT-ONLY coverage in the RUN suite: no PE fixture exists, so only the not-a-PE refusal (`unsupported_target`, no MZ signature) is proven. The recovery output above is the contract, not run evidence.
- Owners whose super struct or property types cannot be resolved are excluded and reported by name — never guessed into the schema.
- A nonexistent target is a whole-call refusal coded `target_unavailable` — no result is fabricated for a target that could not be read.
- An empty argument object is refused as `invalid_request` naming the missing `target` argument — the tool never guesses a target.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). recover_zen_schema 4/4 PASS: the not-a-PE refusal contract, the wrong-format refusal, the missing-target refusal, and the malformed-args refusal. CONTRACT-ONLY: no PE fixture exists, so no schema was recovered in the run — the happy path is unproven and this skill does not claim it.

## Guardrails

- Preconditions: the Unreal artefact is in hand in the form the chosen tool reads (.uasset package, Zen package, .utoc container, .pak archive, or the shipping executable for schema recovery).
- Forbidden: guessing a Zen schema the executable's reflection data does not carry; reporting a pak index entry as verified that the SHA-1 check did not verify.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the Unreal censuses: package summary map and export payloads, the Zen package walk, the IoStore chunk directory, the SHA-1-verified pak index, and the recovered .usmap schema.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: pak entries are SHA-1-verified against the index; census counts are deterministic over the same artefacts.
- Failure output: the tool's refusal verbatim, naming the target it failed on
