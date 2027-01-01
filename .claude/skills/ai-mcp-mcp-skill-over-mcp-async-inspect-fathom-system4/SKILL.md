---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-system4
description: >-
  Inspect AliceSoft System4 artefacts with fathom: the .afa archive census (encrypted index reported as such, signature carve of plain data), the .ain scenario census (section tiling, MSG layer state), and the EX data-table census (HEAD/DATA tiling, grammar counts, content never emitted). Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `inspect_system4_afa`, `inspect_system4_ain`, `inspect_system4_ex`. Use when an AliceSoft System4 title's .afa archive, .ain scenario, or EX data table must be censused — structure, tiling, carve signatures, field families, and counts. Trigger keywords: inspect_system4_afa, inspect_system4_ain, inspect_system4_ex, System4, AliceSoft, AFAH, AIN, AI2, EX HEAD, EXTF.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - inspect_system4_afa
    - inspect_system4_ain
    - inspect_system4_ex
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom System4 — AliceSoft AFA, AIN, and EX inspection

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Three System4 formats, one shared discipline: structure and counts only — decoded content is never emitted by any of the three. The AFA's index is encrypted and is reported encrypted-not-decoded (its key is not in the holding); the AIN's MSG layer is either key-not-provided or statistics under a fail-closed likelihood validation, with the key seat-held via an environment variable — never an argument, never in a record; the EX census decodes payloads internally to walk the table grammar and emits counts and validation only. All three are contract-proven: no System4 fixture exists in the suite tree, and each tool's graded leg is its magic refusal, stated plainly in its Proof section.

## The workflow — how the family composes

1. **Route by magic, not extension**: AFAH → `inspect_system4_afa`; AI2 → `inspect_system4_ain`; EX HEAD chunk → `inspect_system4_ex`. Each refuses the others' formats by name — the refusal names the expected magic and is the routing signal.
2. **`inspect_system4_afa`**: header + encrypted-index size/distribution (reported as encrypted-not-decoded; no entry names are claimed from an unread index) + the signature carve of plain data (QNT headers with dimensions, Ogg page counts, EX HEAD/EXTF pairs). Carved EX pairs route to step 4.
3. **`inspect_system4_ain`**: the section table must tile exactly or the file refuses. Report the MSG layer's state explicitly: key-not-provided, or decoded-distribution statistics under the likelihood validation when the seat-held key file (FATHOM_SYSTEM4_MSG_KEY_FILE) is present. The key is never passed as an argument, printed, or stored in a record; string content is never emitted either way.
4. **`inspect_system4_ex`**: HEAD/DATA walk must tile the file; HEAD declares the EXTF family and field count; DATA is walked under the six-type grammar for counts and structural validation. An AFA target is carved for its EX pairs and each decoded the same way.

No entry extraction exists in this family: the AFA verb is a census, and extraction questions route elsewhere or wait for a named verb.

## `inspect_system4_afa`

Census one AliceSoft System4 .afa archive (AFAH v3): header, the encrypted index region's size and byte distribution (reported as encrypted-not-decoded; its key is not in the holding), and a signature carve of the plain file data — QNT image headers with dimensions, Ogg page/BOS/EOS counts, EX HEAD/EXTF pairs. No entry extraction: the index is encrypted

- Provider: `system4` · class: `read` ·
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
inspect_system4_afa({
  "target": "<one System4 .afa archive under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no System4 AFA fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'target lacks the AFAH magic of a System4 AFA archive'.

### Output and verification

One AliceSoft System4 .afa archive (AFAH v3): header, the encrypted index region's size and byte distribution (reported as encrypted-not-decoded; its key is not in the holding), and a signature carve of the plain file data — QNT image headers with dimensions, Ogg page/BOS/EOS counts, EX HEAD/EXTF pairs. No entry extraction: the index is encrypted.

Verify:
- Keep carved signatures and the index state in separate columns: carve facts are from plain data; the index contributed size/distribution only.
- State 'index encrypted, not decoded' in any record that cites this census.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_system4_ex`** — decodes EX data-table pairs — including the EX HEAD/EXTF pairs this census carves out of an AFA. The archive census is this tool.
- **`inspect_xp3_archive`** — the KiriKiri XP3 census — a different VN archive family with a readable index. System4 AFA is this tool.

### Failure modes

- The index region is reported encrypted-not-decoded: entry names/counts from the index are never claimed, because the index was not read.
- A non-AFA target refuses on the AFAH magic; the signature carve of a foreign file is not an AFA census.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_system4_afa 4/4 PASS: the contract AFAH-magic refusal (unsupported_target), plus the missing-target and malformed-args legs. Contract-only coverage: no System4 AFA fixture exists; only the AFAH-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `inspect_system4_ain`

Census one AliceSoft System4 .ain scenario: AI2 header, zlib-inflated section table (VERS/CODE by declared size, MSG by record walk, ENUM by name walk, the remaining count sections located by a chain scan that must tile exactly or the file is refused). The MSG string table's transform is recovered: with the operator's seat-held key file (FATHOM_SYSTEM4_MSG_KEY_FILE) the rung reports decoded-distribution statistics under a fail-closed likelihood validation; without one it reports the layer as key-not-provided. String content is never emitted

- Provider: `system4` · class: `read` ·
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
inspect_system4_ain({
  "target": "<one System4 .ain scenario file under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no System4 AIN fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused on the AI2 magic (unsupported_target class). The key-file behaviour is the live schema's contract: the MSG key is seat-held via FATHOM_SYSTEM4_MSG_KEY_FILE and is never an argument.

### Output and verification

One AliceSoft System4 .ain scenario: AI2 header, zlib-inflated section table (VERS/CODE by declared size, MSG by record walk, ENUM by name walk, remaining count sections by a chain scan that must tile exactly or the file is refused). The MSG transform is recovered: with the operator's seat-held key file the rung reports decoded-distribution statistics under a fail-closed likelihood validation; without one it reports the layer as key-not-provided. String content is never emitted.

Verify:
- Report which MSG state ran (key-not-provided, or statistics under the named validation) — the two are different records.
- Never route the key through arguments or files in the record: it is seat-held via the environment variable the schema names.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_system4_ex`** — EX data tables. The .ain scenario structure is this tool.
- **`inspect_system4_afa`** — the AFA archive census. A loose .ain file is this tool.

### Failure modes

- A section chain that does not tile exactly refuses the file — a near-tiling AIN is not censused on a best-effort basis.
- Without the seat-held key file the MSG layer is key-not-provided: decoded-string claims are impossible from this census, and string content is never emitted even with the key (statistics only).

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_system4_ain 4/4 PASS: the contract AI2-magic refusal, plus the missing-target and malformed-args legs. Contract-only coverage: no System4 AIN fixture exists; only the AI2-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `inspect_system4_ex`

Census one AliceSoft System4 EX data-table file: the HEAD/DATA chunk walk must tile the file; HEAD declares the EXTF field family and field count, and DATA payloads are decoded (popcount-rotation descramble, bounded inflate to the declared size) and walked under the six-type table grammar — counts and structural validation only, decoded content is never emitted. An AFA v3 container target is carved for its EX HEAD/DATA pairs and each pair is decoded the same way

- Provider: `system4` · class: `read` ·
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
inspect_system4_ex({
  "target": "<one System4 EX data-table file (or AFA v3 container) under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no System4 EX fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'target does not open with an EX HEAD chunk'.

### Output and verification

One AliceSoft System4 EX data-table file: the HEAD/DATA chunk walk must tile the file; HEAD declares the EXTF field family and field count, and DATA payloads are decoded (popcount-rotation descramble, bounded inflate to the declared size) and walked under the six-type table grammar — counts and structural validation only, decoded content is never emitted. An AFA v3 container target is carved for its EX HEAD/DATA pairs and each pair decoded the same way.

Verify:
- Reconcile the walk: HEAD + DATA chunks tile the file exactly, or the result is a refusal, not a census.
- Cite field families/counts from HEAD and row counts from the grammar walk — never decoded cell content.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_system4_afa`** — censuses the AFA archive and carves its EX pairs by signature. Decoding an EX pair's table grammar is this tool.
- **`inspect_system4_ain`** — the .ain scenario census. EX data tables are this tool.

### Failure modes

- A HEAD/DATA walk that does not tile the file refuses it — no partial table census is assembled from the chunks that do parse.
- Decoded content is never emitted: counts and structural validation only, so row values quoted in a record did not come from this census.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_system4_ex 4/4 PASS: the contract EX HEAD-chunk refusal (unsupported_target), plus the missing-target and malformed-args legs. Contract-only coverage: no System4 EX fixture exists; only the HEAD-chunk refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

## Guardrails

- Preconditions: the target is an AliceSoft System4 artefact in hand (.afa, .ain, or EX table), read as data — the census runs before any carve is reported.
- Forbidden: emitting EX table content (the EX census reports grammar and counts, content never emitted); presenting signature-carved plain data from an encrypted .afa index as index data — the encrypted index is reported as encrypted; reporting section tiling the walk did not produce.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the System4 censuses — the .afa archive census (index state named, plain-data signature carve), the .ain scenario census (section tiling, MSG layer state), and the EX data-table census (HEAD/DATA tiling, grammar counts).
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: tiling and counts reconcile against the artefact's own section structures as the tools walk them.
- Failure output: the tool's refusal verbatim, naming the target it failed on
