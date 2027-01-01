---
name: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-vn-engines
description: >-
  Operate the visual-novel engine formats with fathom: Ren'Py RPA archive census and extraction, .rpyc decompilation through the restricted pickle interpreter, and KiriKiri XP3 archive census and extraction — manifests throughout, protected and slot-2 content handled by rule, never by exception. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `decompile_rpyc`, `extract_renpy_archive`, `extract_xp3_archive`, `inspect_renpy_archive`, `inspect_xp3_archive`. Use when a Ren'Py RPA archive must be censused or extracted, .rpyc scripts decompiled to .rpy, or a KiriKiri XP3 archive censused or extracted. Trigger keywords: decompile_rpyc, extract_renpy_archive, extract_xp3_archive, inspect_renpy_archive, inspect_xp3_archive, Ren'Py, RPA, rpyc, RPC2, KiriKiri, XP3.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - decompile_rpyc
    - extract_renpy_archive
    - extract_xp3_archive
    - inspect_renpy_archive
    - inspect_xp3_archive
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom VN engines — Ren'Py RPA/rpyc and KiriKiri XP3 operation

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two engine families, each with the census/extraction split, plus the decompiler. The security spine of this family is the pickle discipline: both the RPA index census and the .rpyc decompiler read pickle data ONLY through restricted interpreters (data-only for the index; AST-mirror types for scripts) — arbitrary pickle execution is forbidden by design, and any request to 'just unpickle it' is refused as a branch of this skill. All five tools are contract-proven (no RPA, RPC2, or XP3 fixture exists in the suite tree); each Proof section states that plainly. Entry paths are confined to the output directory at extraction, XP3 protected entries are recorded never written, and rpyc slot 2 is censused never decompiled.

## The workflow — how the family composes

1. **Census before extraction, per format**: `inspect_renpy_archive` (RPA-3.0/2.0 header + key facts, segment SHA-256 over stored bytes — the format has NO content anchor and the census says so) or `inspect_xp3_archive` (index form, entries, sizes, protection flags). The census is the expectation the extraction manifest reconciles against.
2. **Extraction**: `extract_renpy_archive` (entry content = stored prefix + stored range per segment; paths confined to output_dir) or `extract_xp3_archive` (segments concatenated in index order, inflated where flagged, written only at exactly the declared size; protected entries recorded, never written). Read the manifest entry by entry.
3. **`decompile_rpyc`** for compiled scripts (RPC2, Ren'Py 8.2 node set): reconstructions are structural .rpy (formatting/comments unrecoverable, stated not smoothed), per-file census + manifest; slot 2 (translation mirror) is censused, never decompiled.
4. **The pickle rule, absolute**: index and script pickles are read only by the restricted interpreters. A pickle naming types outside the mirror set is refused; there is no real-unpickler fallback in this family, for any reason, under any time pressure.

Cross-reference: dialogue/story structure over the same titles is the dialogue census (another games lane); ZIP archives are the extraction family's `extract_zip_archive` — RPA/XP3 are not ZIPs.

## `decompile_rpyc`

Decompile Ren'Py .rpyc scripts (RPC2 containers, Ren'Py 8.2 node set) into readable .rpy reconstructions with a per-file structural census and a manifest: the pickle layer is a restricted interpreter that constructs only the rung's own AST mirror types — arbitrary pickle execution is forbidden by design; slot 2 (the translation mirror) is censused, never decompiled; reconstructions are structural, since formatting and comments are not recoverable from the compiled form

- Provider: `renpy` · class: `observe` ·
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
decompile_rpyc({
  "output_dir": "<output dir under a target root>",
  "target": "<.rpyc file or tree of them under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no real RPC2 .rpyc fixture exists (the Ren'Py fixture's .rpyc is a text stand-in); the graded call handed the tool the stand-in and it refused on the RPC2 magic (artifact_integrity class). The restricted-interpreter contract is the security leg the suite encodes.

### Output and verification

Decompilation of Ren'Py .rpyc scripts (RPC2 containers, Ren'Py 8.2 node set) into readable .rpy reconstructions, with a per-file structural census and a manifest. The pickle layer is a restricted interpreter constructing only the rung's own AST mirror types — arbitrary pickle execution is forbidden by design. Slot 2 (the translation mirror) is censused, never decompiled. Reconstructions are structural: formatting and comments are not recoverable from the compiled form.

Verify:
- Read reconstructions as structural: statement order and content, not original formatting or comments.
- Reconcile the manifest's per-file census against the input set — every .rpyc decompiled, refused by name, or slot-2-censused.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_renpy_archive`** — censuses an RPA archive's index (restricted data-only interpreter). Compiled scripts are this tool.
- **`census_dialogue_tree (games pack, another lane)`** — censuses dialogue/story structure incl. .rpyc at strings level. Actual .rpyc decompilation to .rpy is this tool.

### Failure modes

- A pickle stream naming types outside the AST mirror set is refused — the restricted interpreter never falls back to real unpickling, however the file is framed.
- Slot 2 is censused, never decompiled: a 'decompiled translation mirror' in an output tree did not come from this tool.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). decompile_rpyc 4/4 PASS: the contract RPC2-magic refusal on the text stand-in, plus the missing-target and malformed-args legs. Contract-only coverage: no real RPC2 .rpyc fixture exists; only the magic-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `extract_renpy_archive`

Extract the files of a Ren'Py RPA archive (2.0 and 3.0) into an output directory under a target root, with a manifest: entry content is each segment's stored prefix followed by its stored range; entry paths are confined to the output directory

- Provider: `renpy` · class: `observe` ·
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
extract_renpy_archive({
  "output_dir": "<output dir under a target root>",
  "target": "<one Ren'Py .rpa archive under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no RPA archive fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'unrecognised archive header (expected an RPA-3.0 or RPA-2.0 line)'.

### Output and verification

Extraction of a Ren'Py RPA archive (2.0 and 3.0) into an output directory under a target root, with a manifest: entry content is each segment's stored prefix followed by its stored range; entry paths are confined to the output directory.

Verify:
- Reconcile the manifest against inspect_renpy_archive's segment census for the same archive.
- Confirm no manifest path resolves outside the output directory.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_renpy_archive`** — the read-only RPA census (header, key facts, segment hashes). Extraction is this tool.
- **`extract_zip_archive (games extraction skill)`** — ZIP archives with CRC verification. RPA archives are this tool; the formats and their checks differ.

### Failure modes

- Entry paths are confined to the output directory: a traversal entry never writes outside it.
- An archive whose header is neither RPA-3.0 nor RPA-2.0 refuses whole-call — no index is improvised from the bytes.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_renpy_archive 4/4 PASS: the contract header refusal (unsupported_target naming the accepted RPA lines), plus the missing-target and malformed-args legs. Contract-only coverage: no RPA archive fixture exists; only the header-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `extract_xp3_archive`

Extract a KiriKiri .xp3 archive's entries into an output directory under a target root, with a manifest: entry content is the concatenation of its segments in index order, inflated where flagged, written only at exactly the declared size; protected entries are recorded, never written

- Provider: `kirikiri` · class: `observe` ·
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
extract_xp3_archive({
  "output_dir": "<output dir under a target root>",
  "target": "<one KiriKiri .xp3 archive under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no KiriKiri XP3 fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'target lacks the XP3 magic'.

### Output and verification

Extraction of a KiriKiri .xp3 archive's entries into an output directory under a target root, with a manifest: entry content is the concatenation of its segments in index order, inflated where flagged, written only at exactly the declared size. Protected entries are recorded, never written.

Verify:
- Reconcile the manifest against inspect_xp3_archive's entry census: extracted at declared size, protected-recorded, or refused by name.
- Confirm protected entries contributed zero bytes to the output tree.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_xp3_archive`** — the read-only XP3 census (index form, entries, protection flags). Extraction is this tool.
- **`extract_renpy_archive`** — Ren'Py RPA archives. KiriKiri XP3 archives are this tool.

### Failure modes

- A protected entry is recorded in the manifest, never written — protection is a disposition, not an obstacle to route around.
- An entry whose assembled content is not exactly the declared size is not written at a wrong size.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_xp3_archive 4/4 PASS: the contract XP3-magic refusal (unsupported_target), plus the missing-target and malformed-args legs. Contract-only coverage: no XP3 fixture exists; only the magic-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `inspect_renpy_archive`

Ren'Py RPA archive census (RPA-3.0 and RPA-2.0): header and key facts, a restricted data-only pickle interpreter for the index (never a real unpickler), and SHA-256 of every segment's stored bytes; the format carries no content anchor and the census says so

- Provider: `renpy` · class: `read` ·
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
inspect_renpy_archive({
  "target": "<one Ren'Py .rpa archive under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no RPA archive fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'unrecognised archive header (expected an RPA-3.0 or RPA-2.0 line)'.

### Output and verification

Ren'Py RPA archive census (RPA-3.0 and RPA-2.0): header and key facts, a restricted data-only pickle interpreter for the index (never a real unpickler), and SHA-256 of every segment's stored bytes. The format carries no content anchor and the census says so.

Verify:
- Cite segment hashes as stored-byte hashes — the no-content-anchor limit is part of the result.
- Reconcile entry counts against the header/key facts before using the census as an extraction expectation.

### Near-miss neighbours — when NOT to use this tool

- **`extract_renpy_archive`** — writes the archive's files out with a manifest. The census is this tool and writes nothing.
- **`decompile_rpyc`** — decompiles the .rpyc scripts an archive may carry. The archive index census is this tool.

### Failure modes

- The index is read by a restricted data-only interpreter: an index pickle naming executable types is refused, never unpickled for real.
- There is no content anchor in the format: segment hashes are over stored bytes, and the census never upgrades them to content verification.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_renpy_archive 4/4 PASS: the contract header refusal (unsupported_target), plus the missing-target and malformed-args legs. Contract-only coverage: no RPA archive fixture exists; only the header-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `inspect_xp3_archive`

Census one KiriKiri .xp3 archive: index form (plain or zlib-compressed), per-entry names, original/stored sizes, segment counts and compression, protection flags

- Provider: `kirikiri` · class: `read` ·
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
inspect_xp3_archive({
  "target": "<one KiriKiri .xp3 archive under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no XP3 fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'target lacks the XP3 magic'.

### Output and verification

One KiriKiri .xp3 archive: index form (plain or zlib-compressed), per-entry names, original/stored sizes, segment counts and compression, protection flags.

Verify:
- Reconcile per-entry original vs stored sizes with segment counts — compression claims must arithmetically close.
- Carry the index form (plain vs zlib) into the record; it determines how the index was read.

### Near-miss neighbours — when NOT to use this tool

- **`extract_xp3_archive`** — writes entries out with a manifest. The census is this tool.
- **`inspect_renpy_archive`** — Ren'Py RPA census. KiriKiri XP3 is this tool.

### Failure modes

- A non-XP3 target refuses on the magic — entry facts are never assembled from a foreign archive's bytes.
- Protection flags are census facts: a protected entry is flagged here and recorded-not-written at extraction; the census itself extracts nothing.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_xp3_archive 4/4 PASS: the contract XP3-magic refusal (unsupported_target), plus the missing-target and malformed-args legs. Contract-only coverage: no XP3 fixture exists; only the magic-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

## Guardrails

- Preconditions: the VN artefact in hand is the one the task names (an RPA archive, .rpyc scripts, or an XP3 archive), and its census runs before any extraction or decompilation is reported.
- Forbidden: reading pickle data with a real unpickler — index and script pickles are read ONLY through the restricted interpreters, for any reason, under any time pressure; decompiling rpyc slot 2 (translation mirror — censused, never decompiled); writing XP3 protected entries (recorded, never written); presenting a structural .rpy reconstruction as the original source (formatting and comments are unrecoverable and stated, not smoothed).
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the VN readings and artefacts — the RPA census (header, key facts, segment SHA-256) and its extraction manifest, the XP3 census (index form, entries, sizes, protection flags) and its extraction manifest with protected entries recorded, and per-file .rpyc decompilation censuses with structural .rpy reconstructions.
- Homes: the calling lane's record home for readings; extracted and decompiled artefacts land in the output directory named by the call, entry paths confined to it, originals never modified.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: extraction manifests reconcile entry by entry against the census that preceded them; XP3 writes land at exactly the declared size.
- Failure output: the tool's refusal verbatim, naming the target it failed on
