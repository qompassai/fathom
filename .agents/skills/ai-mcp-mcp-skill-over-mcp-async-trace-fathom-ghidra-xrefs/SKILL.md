---
name: ai-mcp-mcp-skill-over-mcp-async-trace-fathom-ghidra-xrefs
description: >-
  Trace cross-references in a Ghidra program through fathom: read references into and out of an address, census defined data items (plain and ranked by referencedness), and assert or retract memory references by exact from/to pair. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `add_memory_reference`, `get_xrefs_from`, `get_xrefs_to`, `list_data_items`, `list_data_items_by_xrefs`, `remove_reference`. Use when references into or out of an address must be read, defined data items must be censused or ranked by how referenced they are, or a memory reference must be added or removed in a Ghidra program through fathom. Trigger keywords: get_xrefs_to, get_xrefs_from, list_data_items, list_data_items_by_xrefs, add_memory_reference, remove_reference, ghidra xrefs, cross-references.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - add_memory_reference
    - get_xrefs_from
    - get_xrefs_to
    - list_data_items
    - list_data_items_by_xrefs
    - remove_reference
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom ghidra xrefs — references and data items

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

This family is the reference graph of a Ghidra program: who points at an address, what an address points at, which data items exist and how referenced they are, and the two writes that edit the graph by hand. Direction is the family's first discipline — on the proven fixture the same address (entry, 00401000) has a to-census of 2 (the EXTERNAL entry-point reference and the DATA reference from the ELF header's e_entry field at 00400018) and a from-census of 0, so confusing the directions inverts reality. The data-item censuses carry the second: the ELF loader defines exactly two items in the fixture, and the by-xrefs ranking orders them by descending reference count, not by address. Hand-added references are analyst assertions inside that graph: they are proven by the censuses afterwards, and they are retracted by the exact pair that asserted them.

## The workflow — how the family composes

**Verify before you write.** Every mutation in this family is execute-class and default-deny (an `allow_tools` grant is required; without one the refusal is `access_denied`, which is a policy answer, not an argument error). Before any write, read the current state with the read-side siblings (the ghidra read family's signature / variables / documentation censuses, or this family's own read tools where it has them) so the write is aimed at a state you have actually seen. After the write, read back: a mutation is proven by its postconditions string AND by the read-back, never by the call's success alone.
**Transaction discipline.** All of these writes run through the transactional G2 path: applied 1, transaction committed, a postconditions finding verifying the recorded effect, and project_hash_before/after (volatile digests — shape only). Any failed precondition rolls the whole transaction back; a rolled-back call leaves the program exactly as it was and must be re-decided from the failure, not retried blind. Batch forms are ONE transaction: read the envelope's applied count as the outcome — a submitted list is not a result, and a partial reading (some entries applied, some refused) is reported as exactly that, never rounded up to success.
3. **Direction before conclusion.** Always name the direction you read: `get_xrefs_to` (who points here) and `get_xrefs_from` (what this points at) are different censuses with different honest empties — entry's from-census is empty (matched 0) while its to-census holds the EXTERNAL and header DATA references. An empty result is a fact about that direction at that address, not a lookup failure.
4. **Rank is referencedness, nothing else.** `list_data_items_by_xrefs` orders by descending reference count: on the fixture the 1-reference Elf64_Phdr[1] precedes the 0-reference Elf64_Ehdr. Never read the ranking as address order, importance, or defect — reconcile it against the plain `list_data_items` census (total and per-item counts) before drawing conclusions.
5. **Hand-edits are assertions.** `add_memory_reference` records an analyst-asserted edge (the optional `type` classifies it); afterwards the to/from censuses at both ends are the proof it landed as intended. `remove_reference` retracts by the exact from+to pair — census both directions first, especially before removing an edge analysis derived rather than one you asserted: the envelope reports the removal, the judgement about derived edges is yours.
6. **Paging honesty.** The read tools page with limit/offset and report matched/total for the whole census; a page is not the census. When a count matters (matched 2 at entry), state whether it is the total or a page's length.

## `add_memory_reference`

Add a memory reference between two addresses (Execute; transactional G2 mutation path)

- Provider: `ghidra` · class: `execute` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `from` | string | yes | — |
| `target` | string | yes | Path under a configured target root |
| `to` | string | yes | — |
| `type` | string | no | — |

Worked example (from the tool's probe/eval fixtures):

```json
add_memory_reference({
  "from": "00401000",
  "target": "@ref:proof-subject-binary/subject.elf",
  "to": "00401000"
})
```

Suite call args (fathom eval suite ghidra.json, RUN 2026-12-19; the @ref target is the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64, entry at 00401000). Records a memory reference from 00401000 to itself. Optional `type` in the schema classifies the reference. A hand-added reference is an analyst assertion in the graph — the xrefs census afterwards is how you prove it landed.

### Output and verification

The transactional G2 mutation envelope: `applied`, the transaction state (committed), a postconditions finding verifying the recorded effect, and project_hash_before/after (volatile project digests — FORMAT D2 shape-safe; compare shape, never values). On success the postconditions verify 'reference=401000->401000'.

Verify:
- Read the envelope, not the call: applied must be 1, the transaction committed, and the postconditions string must read 'reference=401000->401000' — anything else is a rollback, whatever the prose says.
- Re-read with the cluster's read-side sibling after the write (signature/variables census for functions, layout/enum census for types, get_comment/list_bookmarks for annotations, get_function_tags/list_function_tags for tags, get_xrefs_* for references): the write is proven by the read-back, not by the envelope alone.

### Near-miss neighbours — when NOT to use this tool

- **`remove_reference`** — the inverse, identified by the same from+to pair; add asserts a reference, remove retracts exactly that pair.
- **`get_xrefs_to / get_xrefs_from`** — the read censuses that prove a reference exists; a hand-added reference is an analyst assertion until the census shows it.

### Failure modes

- Execute-class and default-deny: with no `allow_tools` grant the call is refused `access_denied` naming the default-deny rule and nothing mutates — proven verbatim for rename_function in this suite; the class rule is uniform across the ghidra mutation tools. Do not read the denial as an argument error.
- Any failed precondition rolls the whole transaction back: the envelope reports the failure and the program is left as it was — a partial write is never the outcome, and a rolled-back call must be re-decided, not retried blind.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). add_memory_reference 1/1 PASS: the self-reference recorded commits with 'reference=401000->401000'.

---
## `get_xrefs_from`

References recorded from one address (paged)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `address` | string | yes | — |
| `limit` | integer | no | — |
| `offset` | integer | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_xrefs_from({
  "address": "00401000",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args (fathom eval suite ghidra.json, RUN 2026-12-19; the @ref target is the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64, entry at 00401000). No references originate at 00401000 (the entry instruction neither calls nor addresses data). An empty from-census is a fact about the address, not a failed lookup. limit/offset paging is in the schema.

### Output and verification

A read envelope: the finding(s) for the queried subject plus coverage/matched accounting. On the suite fixture: matched 0, references empty.

Verify:
- Check the result against the fixture-scale fact the suite proved: matched 0, references empty.
- Carry empty results as recorded states (empty list / matched 0 / total 0), never as errors and never as missing fields.

### Near-miss neighbours — when NOT to use this tool

- **`get_xrefs_to`** — the opposite direction on the same address: on the fixture, from is empty (matched 0) while to holds 2 — confusing them inverts the graph.
- **`list_data_items_by_xrefs`** — ranks DATA ITEMS by reference count program-wide; this tool censuses references at one address.

### Failure modes

- A target that does not exist under the configured roots is a whole-call refusal coded `target_unavailable` — no result is fabricated for a program that could not be read (the pack-wide contract, proven on the read side of this suite).
- An address outside the 1..=16 hex-digit grammar is refused at argument validation with `invalid_request` — proven verbatim for create_label ('zzzz') in this suite — and no mutation batch runs.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_xrefs_from 1/1 PASS: the from-census at entry is empty with matched 0 — the honest negative.

---
## `get_xrefs_to`

References to one address, with referencing functions (paged)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `address` | string | yes | — |
| `limit` | integer | no | — |
| `offset` | integer | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_xrefs_to({
  "address": "00401000",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args (fathom eval suite ghidra.json, RUN 2026-12-19; the @ref target is the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64, entry at 00401000). Two references point at 00401000: the EXTERNAL entry-point reference and the DATA reference from the ELF header's e_entry field at 00400018. Direction matters: this is the to-census; get_xrefs_from on the same address is empty.

### Output and verification

A read envelope: the finding(s) for the queried subject plus coverage/matched accounting. On the suite fixture: matched 2 — EXTERNAL entry-point ref + DATA ref from 00400018.

Verify:
- Check the result against the fixture-scale fact the suite proved: matched 2 — EXTERNAL entry-point ref + DATA ref from 00400018.
- Carry empty results as recorded states (empty list / matched 0 / total 0), never as errors and never as missing fields.

### Near-miss neighbours — when NOT to use this tool

- **`get_xrefs_from`** — the opposite direction; entry's to-census holds the EXTERNAL + header DATA refs while its from-census is empty.
- **`get_function_xrefs (ghidra read family, sibling lane)`** — function-scoped both-directions census; this tool is address-scoped, one direction.

### Failure modes

- A target that does not exist under the configured roots is a whole-call refusal coded `target_unavailable` — no result is fabricated for a program that could not be read (the pack-wide contract, proven on the read side of this suite).
- An address outside the 1..=16 hex-digit grammar is refused at argument validation with `invalid_request` — proven verbatim for create_label ('zzzz') in this suite — and no mutation batch runs.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_xrefs_to 1/1 PASS: the to-census at entry holds exactly the EXTERNAL entry-point ref and the DATA ref from 00400018 (matched 2).

---
## `list_data_items`

Defined data items with types, values, and reference counts (paged)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `limit` | integer | no | — |
| `offset` | integer | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
list_data_items({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args (fathom eval suite ghidra.json, RUN 2026-12-19; the @ref target is the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64, entry at 00401000). Ghidra's ELF loader defines exactly two data items in the fixture. limit/offset paging is in the schema; total is the whole census, not the page.

### Output and verification

A read envelope: the finding(s) for the queried subject plus coverage/matched accounting. On the suite fixture: total 2 — Elf64_Ehdr (64 B) at 00400000, Elf64_Phdr[1] (56 B) at 00400040 with 1 reference.

Verify:
- Check the result against the fixture-scale fact the suite proved: total 2 — Elf64_Ehdr (64 B) at 00400000, Elf64_Phdr[1] (56 B) at 00400040 with 1 reference.
- Carry empty results as recorded states (empty list / matched 0 / total 0), never as errors and never as missing fields.

### Near-miss neighbours — when NOT to use this tool

- **`list_data_items_by_xrefs`** — the same census RANKED by descending reference count; this tool's order is the listing order — do not read rank into it.
- **`get_xrefs_to`** — references INTO one address; this census is every defined data item with its reference count.

### Failure modes

- A target that does not exist under the configured roots is a whole-call refusal coded `target_unavailable` — no result is fabricated for a program that could not be read (the pack-wide contract, proven on the read side of this suite).

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_data_items 1/1 PASS: the fixture holds exactly 2 defined data items (Elf64_Ehdr 64 B; Elf64_Phdr[1] with 1 reference).

---
## `list_data_items_by_xrefs`

Defined data items ranked by references to them (paged)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `limit` | integer | no | — |
| `offset` | integer | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
list_data_items_by_xrefs({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args (fathom eval suite ghidra.json, RUN 2026-12-19; the @ref target is the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64, entry at 00401000). The ranking is by DESCENDING reference count, not address order — the 1-reference phdr array precedes the 0-reference header. Read rank as referencedness, never as address or importance beyond it.

### Output and verification

A read envelope: the finding(s) for the queried subject plus coverage/matched accounting. On the suite fixture: Elf64_Phdr[1] (1 reference) ranks before Elf64_Ehdr (0 references).

Verify:
- Check the result against the fixture-scale fact the suite proved: Elf64_Phdr[1] (1 reference) ranks before Elf64_Ehdr (0 references).
- Carry empty results as recorded states (empty list / matched 0 / total 0), never as errors and never as missing fields.

### Near-miss neighbours — when NOT to use this tool

- **`list_data_items`** — the unranked census; ranking here is by referencedness only — the header (0 refs) ranking last is not a defect.
- **`get_xrefs_from`** — references OUT of one address; this ranks items by references in.

### Failure modes

- A target that does not exist under the configured roots is a whole-call refusal coded `target_unavailable` — no result is fabricated for a program that could not be read (the pack-wide contract, proven on the read side of this suite).

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_data_items_by_xrefs 1/1 PASS: the ranking is by descending reference count: the 1-reference phdr array precedes the 0-reference header.

---
## `remove_reference`

Remove the references between two addresses (Execute; transactional G2 mutation path)

- Provider: `ghidra` · class: `execute` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `from` | string | yes | — |
| `target` | string | yes | Path under a configured target root |
| `to` | string | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
remove_reference({
  "from": "00401000",
  "target": "@ref:proof-subject-binary/subject.elf",
  "to": "00401000"
})
```

Suite call args (fathom eval suite ghidra.json, RUN 2026-12-19; the @ref target is the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64, entry at 00401000). Removes the setup-added self-reference at 00401000. From+to identify the reference exactly; removing a reference that analysis derived (vs one add_memory_reference asserted) is a judgement the operator owns — census both directions first.

### Output and verification

The transactional G2 mutation envelope: `applied`, the transaction state (committed), a postconditions finding verifying the recorded effect, and project_hash_before/after (volatile project digests — FORMAT D2 shape-safe; compare shape, never values). On success the postconditions verify 'reference!=removed:401000->401000'.

Verify:
- Read the envelope, not the call: applied must be 1, the transaction committed, and the postconditions string must read 'reference!=removed:401000->401000' — anything else is a rollback, whatever the prose says.
- Re-read with the cluster's read-side sibling after the write (signature/variables census for functions, layout/enum census for types, get_comment/list_bookmarks for annotations, get_function_tags/list_function_tags for tags, get_xrefs_* for references): the write is proven by the read-back, not by the envelope alone.

### Near-miss neighbours — when NOT to use this tool

- **`add_memory_reference`** — the inverse assertion with the same from+to identity.
- **`delete_label`** — deletes a symbol; a reference is a graph edge, not a symbol — different store, different postcondition.

### Failure modes

- Execute-class and default-deny: with no `allow_tools` grant the call is refused `access_denied` naming the default-deny rule and nothing mutates — proven verbatim for rename_function in this suite; the class rule is uniform across the ghidra mutation tools. Do not read the denial as an argument error.
- Any failed precondition rolls the whole transaction back: the envelope reports the failure and the program is left as it was — a partial write is never the outcome, and a rolled-back call must be re-decided, not retried blind.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). remove_reference 1/1 PASS: the setup-added self-reference removed commits with 'reference!=removed:401000->401000'.

## Guardrails

- Preconditions: a real Ghidra program is open under the server's configured roots, and any reference asserted or retracted names its exact from/to pair before the call.
- Forbidden: asserting or retracting a reference by approximate address, or presenting a data-item census ranking as a reference proof — the census ranks by referencedness and the xref reads are the proof; inventing a tool, argument, or schema.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the xref readings and acts of record — references into and out of an address, the defined-data-item census plain and ranked by referencedness, and memory-reference add and remove results by exact pair.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: an added or removed reference is verified by re-reading the xrefs for that pair; census counts reconcile against the program's data-item listing.
- Failure output: the tool's refusal verbatim, naming the target it failed on
