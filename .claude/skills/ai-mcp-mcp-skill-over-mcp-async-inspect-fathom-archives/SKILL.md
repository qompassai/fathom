---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-archives
description: >-
  Inspect and extract plain archives with fathom's archive family: the signature-routed container census (ZIP in full, RAR in full, 7z refused by name), the ZIP central-directory census, the RAR4/RAR5 header walk, and RAR stored-entry extraction with per-entry codec/encryption refusals. The inspect/RAR sibling of the extraction family's extract_zip_archive. Covers 4 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `extract_rar_archive`, `inspect_archive_container`, `inspect_rar_archive`, `inspect_zip_archive`. Use when an archive's format or contents must be established by signature before anything is extracted, a ZIP or RAR archive must be censused entry by entry, or a RAR archive's stored entries must be extracted with every other entry dispositioned by name. Trigger keywords: extract_rar_archive, inspect_archive_container, inspect_rar_archive, inspect_zip_archive, archive census, ZIP census, RAR census, rar_codec_unsupported, ZIP64, SFX.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - extract_rar_archive
    - inspect_archive_container
    - inspect_rar_archive
    - inspect_zip_archive
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom archive inspection — signature routing, ZIP and RAR censuses, RAR extraction

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Inspect before extract is this family's whole discipline. The router reads the signature, not the filename: ZIP and RAR each get their full census, a RAR signature past an SFX stub still routes to the RAR census, and 7z is refused by name with its cure scope because no decoder for that stack exists in the estate and a partial census would be fabrication. Both censuses are seek-based, so multi-gigabyte wrappers census without being materialised. The one extraction verb here, extract_rar_archive, is deliberately narrower than its ZIP sibling: stored entries land after size + CRC-32 verification, while compressed entries are refused per entry as rar_codec_unsupported — the named placeholder for the clean-room RAR codec programme — and encrypted/split entries are refused by name. No RAR fixture exists in the suite, so the RAR legs are contract-only: the proven behaviour is the probed signature refusal.

## The workflow — how the family composes

1. **Route by signature — `inspect_archive_container`** when the format is not established: ZIP → the full ZIP census, RAR (including past an SFX stub) → the full RAR census, 7z → refused by name with the reason and cure scope. Report the format the signature found, never the one the extension claims.
2. **Known format goes direct**: `inspect_zip_archive` for ZIP (central directory per entry — method, CRC-32, stored/declared sizes, local-header offset — with every local header and data extent verified) or `inspect_rar_archive` for RAR (header walk per entry — method/dictionary, split/solid/encryption flags, CRC-32, packed/declared sizes — with every header CRC verified; encrypted-header archives refused by name).
3. **Extract only after the census**: ZIP extraction is the sibling extraction family's `extract_zip_archive` (per-entry size + CRC-32 verification before landing; traversal/CRC/unsupported-method refusals per entry) — cross-reference it, do not restate it. RAR extraction is **`extract_rar_archive`** here: stored entries verified and landed, compressed entries refused per entry as rar_codec_unsupported, encrypted and volume-split entries refused by name, all paths confined to the output directory.
4. **Reconcile the manifest against the census**: every censused entry appears in the manifest as extracted or refused-by-name; an entry in neither is a failed leg.

Discipline: the inspect verbs are read-class and write nothing; extract_rar_archive is Observe-class (default-deny until allowlist-named). The census verifies ZIP headers/extents and RAR header CRCs — content CRC verification happens at extraction, and no section may cite a census as content verification.

## `extract_rar_archive`

Extract the stored files of a RAR archive (RAR4 and RAR5) into an output directory under a target root, with a manifest: stored entries are verified against their header size and CRC-32 before landing; compressed entries are refused per entry as rar_codec_unsupported (the placeholder for the clean-room RAR codec programme), and encrypted and volume-split entries are refused per entry, by name, in the manifest; entry paths are confined to the output directory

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
extract_rar_archive({
  "target": "<a RAR4 or RAR5 archive under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (contract eval extract_rar_archive__contract-primary): {"target": "@ref:unity-nonbundle/notabundle.bin", "output_dir": "@work:out"} — a non-RAR file, because no RAR fixture exists; the graded behaviour is the signature refusal below.

### Output and verification

The STORED files of a RAR archive (RAR4 and RAR5) written into the output directory, with a manifest: stored entries are verified against header size and CRC-32 before landing; compressed entries are refused per entry as rar_codec_unsupported (the placeholder for the clean-room RAR codec programme), and encrypted and volume-split entries are refused per entry, by name; entry paths are confined to the output directory. Observe-class: default-deny until allowlist-named.

Verify:
- Read the manifest per entry: extracted / rar_codec_unsupported / encrypted / split are all dispositions — a compressed entry's refusal is the current contract, not a partial extraction.
- Inspect first (inspect_rar_archive or inspect_archive_container) so the manifest can be reconciled against the header walk.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_rar_archive (this skill)`** — the read-only RAR header walk that precedes and verifies against this extraction.
- **`extract_zip_archive (games extraction family skill)`** — ZIP extraction with CRC verification. A RAR archive is this tool, never that one.
- **`inspect_archive_container (this skill)`** — signature routing when the format is not yet known; once the archive is known RAR, extraction is this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no RAR fixture exists; the probed behaviour on a foreign file is an unsupported_target refusal — "no RAR4/RAR5 signature in the first 1 MiB (not a rar archive, or its signature lies past the SFX search window)". Nothing is written.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_rar_archive 4/4 PASS: CONTRACT-ONLY coverage — no RAR entries were extracted: the graded contract is the probed unsupported_target RAR-signature refusal, plus the missing-target, wrong-format, and malformed-args refusals. The stored-entry extraction and per-entry rar_codec_unsupported refusals are stated from the live schema, unproven by this suite's fixtures.

---
## `inspect_archive_container`

Archive container census by signature: a ZIP archive is censused in full (see inspect_zip_archive), and a RAR archive's container is censused in full (see inspect_rar_archive; its compressed entries are refused at extraction as rar_codec_unsupported) — a RAR signature past an SFX stub routes to the RAR census too; 7z archives are refused by name with the reason and the cure scope — no decoder for that stack exists in the estate, and a partial census of it would be fabrication

- Provider: `archive` · class: `read` ·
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
inspect_archive_container({
  "target": "<an archive file under a target root>"
})
```

Suite call args (inspect_archive_container__primary): {"target": "@ref:zip-known/known.zip"} — the F2 ground-truth ZIP (625 B, sha256 449d4649...). On it: status complete, findings zip_archive + entries, coverage examined 3 / total 3 / exhaustive true, format zip, entries 3, total_uncompressed_bytes 1053, zip64 false.

### Output and verification

The signature-routed archive census: a ZIP is censused in full (as inspect_zip_archive), a RAR container is censused in full (as inspect_rar_archive) — a RAR signature past an SFX stub routes to the RAR census too — and 7z archives are refused by name with the reason and the cure scope (no decoder for that stack exists in the estate; a partial census would be fabrication). Seek-based: multi-gigabyte wrappers census without being materialised. Read-class.

Verify:
- Let the signature decide: report the format the tool found, not the format the filename claims.
- A 7z refusal names the cure scope — report it as an estate capability gap, never census a 7z partially.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_zip_archive (this skill)`** — the ZIP census directly, when the archive is already known ZIP.
- **`inspect_rar_archive (this skill)`** — the RAR census directly, when the archive is already known RAR.
- **`inspect_rgss_archive (RPG Maker extraction skill)`** — RGSSAD archives have their own census and are not routed by signature here.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- Handed a file with no archive signature it refuses by name rather than guessing a format from the extension.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_archive_container 4/4 PASS: the signature-routed census on the known ZIP fixture (routed to the full ZIP census: format zip, 3 entries, 1053 uncompressed bytes, exhaustive coverage), plus the missing-target, wrong-format, and malformed-args refusals. The RAR routing and 7z refusal branches are stated from the live schema; the suite's positive leg exercises the ZIP route.

---
## `inspect_rar_archive`

RAR archive census (RAR4 and RAR5, from RARLAB's published container notes): the header walk per entry — name, compression method and dictionary, split/solid/encryption flags, CRC-32, packed and declared sizes — with every header CRC verified. The reader is seek-based, so multi-gigabyte wrappers census without being materialised. Stored entries are verified against the declared CRC-32 at extraction (extract_rar_archive); compressed entries are refused there as rar_codec_unsupported, and archives with encrypted headers are refused by name

- Provider: `archive` · class: `read` ·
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
inspect_rar_archive({
  "target": "<a RAR4 or RAR5 archive under a target root>"
})
```

Suite call args (contract eval inspect_rar_archive__contract-primary): {"target": "@ref:unity-nonbundle/notabundle.bin"} — a non-RAR file, because no RAR fixture exists; the graded behaviour is the signature refusal below.

### Output and verification

The RAR archive census (RAR4 and RAR5, from RARLAB's published container notes): the header walk per entry — name, compression method and dictionary, split/solid/encryption flags, CRC-32, packed and declared sizes — with every header CRC verified. Seek-based, so multi-gigabyte wrappers census without being materialised. Archives with encrypted headers are refused by name. Read-class.

Verify:
- Run this before extract_rar_archive: the header walk (methods, flags, CRCs) predicts exactly which entries will land and which will be refused rar_codec_unsupported.
- Header CRC verification is part of the census claim — a header that fails it is a finding, not an entry to extract hopefully.

### Near-miss neighbours — when NOT to use this tool

- **`extract_rar_archive (this skill)`** — writes the stored entries this census walks, with per-entry refusals for the rest.
- **`inspect_archive_container (this skill)`** — signature routing when the format is unknown; a known RAR goes straight here.
- **`inspect_zip_archive (this skill)`** — the ZIP central-directory census. RAR headers are this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no RAR fixture exists; the probed behaviour on a foreign file is an unsupported_target refusal — "no RAR4/RAR5 signature in the first 1 MiB (not a rar archive, or its signature lies past the SFX search window)". No header walk is fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_rar_archive 4/4 PASS: CONTRACT-ONLY coverage — no RAR archive was censused: the graded contract is the probed unsupported_target RAR-signature refusal, plus the missing-target, wrong-format, and malformed-args refusals. The RAR4/RAR5 header walk is unproven by this suite.

---
## `inspect_zip_archive`

ZIP archive census (classic and ZIP64): the central directory per entry — name, compression method, CRC-32, stored and declared sizes, local-header offset — with every local header and data extent verified. The reader is seek-based, so multi-gigabyte wrappers census without being materialised. Declared CRCs are verified at extraction (extract_zip_archive), and the census record says so

- Provider: `archive` · class: `read` ·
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
inspect_zip_archive({
  "target": "<a ZIP archive (classic or ZIP64) under a target root>"
})
```

Suite call args (inspect_zip_archive__primary): {"target": "@ref:zip-known/known.zip"} — the F2 ground-truth ZIP (625 B, sha256 449d4649...). On it: status complete, findings zip_archive + entries, coverage examined 3 / total 3 / exhaustive true, format zip, entries 3, total_uncompressed_bytes 1053.

### Output and verification

The ZIP archive census (classic and ZIP64): the central directory per entry — name, compression method, CRC-32, stored and declared sizes, local-header offset — with every local header and data extent verified. Seek-based, so multi-gigabyte wrappers census without being materialised. The census record states that declared CRCs are verified at extraction (extract_zip_archive). Read-class.

Verify:
- This census verifies local headers and data extents; the per-entry CRC-32 check against content happens at EXTRACTION — do not cite the census as CRC-verified content.
- Inspect before extracting (extract_zip_archive, extraction family): entry names/methods/sizes here are what the extraction manifest is reconciled against.

### Near-miss neighbours — when NOT to use this tool

- **`extract_zip_archive (games extraction family skill)`** — the extraction sibling: lands the entries this census lists, verifying size + CRC-32 per entry before landing, with per-entry refusals (CRC, traversal, unsupported/encrypted method). Census is this tool; extraction is that one.
- **`inspect_archive_container (this skill)`** — signature routing when the format is unknown; a known ZIP goes straight here.
- **`inspect_rar_archive (this skill)`** — the RAR header walk. ZIP central directories are this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_zip_archive 4/4 PASS: the ZIP census on the known-archive fixture (status complete, exhaustive coverage, 3 entries with methods/CRCs/sizes and verified local headers/extents), plus the missing-target, wrong-format, and malformed-args refusals.

## Guardrails

- Preconditions: the archive's format is established by signature before anything is extracted (inspect_archive_container routes first) — an extension is not a format.
- Forbidden: extracting past a per-entry refusal — codec or encryption refusals disposition that entry by name, they are never worked around; treating a 7z container as readable (it is refused by name); reporting a census that lists only successes.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the archive census (signature route, ZIP central-directory census, RAR4/RAR5 header walk) and, for RAR, the extracted stored entries with every other entry dispositioned by name.
- Homes: the calling lane's record home; this skill writes nothing of its own; extracted RAR stored entries land in the output directory named by the call, originals never modified.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: census entries reconcile against the container's own directory structures (ZIP central directory, RAR headers); extracted entries verify against their header-declared sizes.
- Failure output: the tool's refusal verbatim, naming the target it failed on
