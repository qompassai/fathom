---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-ghidra-names
description: >-
  Census a Ghidra program's naming structure: the symbol inventory, namespaces, classes and their members, external (imported) locations, and the compiler spec's calling conventions — with honest empties for native binaries. Covers 7 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `get_external_location`, `list_calling_conventions`, `list_class_members`, `list_classes`, `list_external_locations`, `list_names`, `list_namespaces`. Use when a program's symbols must be inventoried, its namespace/class structure mapped, its imports (external locations) enumerated or looked up, or the calling conventions of its compiler spec listed. Trigger keywords: fathom ghidra symbols, list_names, list_namespaces, list_classes, external locations, calling conventions, class members, symbol inventory.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - get_external_location
    - list_calling_conventions
    - list_class_members
    - list_classes
    - list_external_locations
    - list_names
    - list_namespaces
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Ghidra names — symbols, namespaces, classes, externals

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Seven read tools over the program's symbol and namespace structure. On a native ELF the honest answers are mostly empty — no classes, no namespaces beyond the global scope, no external locations on a self-contained binary — and the suite (RUN 2026-12-19, fathom 0.9.9) proves those empties are exact, not missing data. The discipline this skill carries: an empty census is a fact about the program; a partial-with-unknown (list_class_members for an absent class) is a different fact from an empty-but-existing container; and internal symbols are never confused with external locations.

## The workflow — how the family composes

1. **Flat inventory first.** `list_names` is the stored-symbol census (names, addresses, sources, types); its total reconciles with binary_overview's symbol count. Ghidra's dynamic LAB_ display names are not stored symbols and never appear here.
2. **Structure second.** `list_namespaces` for the namespace tree, `list_classes` for the class subset. On native binaries both are legitimately empty (total 0) while list_names is not — symbols live in the global scope, which is not itself a listed namespace.
3. **Members only for classes that exist.** `list_class_members` for a class the census does not show answers partial with a class unknown naming the absence — that is the contract, and it must never be rewritten as 'class exists, no members'.
4. **Externals are the imported subset.** `list_external_locations` censuses them (optionally by library); `get_external_location` looks one up by name or address. A defined internal function (entry) correctly matches nothing — empty matches with the query echoed is a recorded negative, not a failed lookup.
5. **Conventions come from the spec.** `list_calling_conventions` lists the compiler spec's roster with its default; a function's recorded convention (functions skill) must appear in it. The roster describes the language, not which conventions the binary's code actually uses.

Read-before-author routing: renaming symbols, creating labels, or editing namespaces is authoring-side work in the sibling skills; this census is the before/after evidence for it.

## `get_external_location`

External (imported) locations matching one name or address

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `address` | string | no | — |
| `name` | string | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_external_location({
  "name": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

External-location lookup (by name, or by address): matches list with the queried name echoed — fixture: matches empty for 'entry', because entry is a defined internal function, not an imported location.

Verify:
- Empty matches for an internal symbol is the correct negative; confirm the symbol's real class via list_names / list_functions.

### Near-miss neighbours — when NOT to use this tool

- **`list_external_locations`** — The full external census; this tool is the single-location lookup (name or address).
- **`list_names`** — list_names covers ALL symbols incl. internal ones; external locations are only the imported subset — never route an internal-symbol question here and read empty as 'symbol absent'.

### Failure modes

- The tool does not confuse internal symbols with externals: empty matches + echoed query is a recorded negative, not a failed lookup.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_external_location 1/1 PASS: lookup by name 'entry' matches nothing — matches empty with the queried name echoed.

---
## `list_calling_conventions`

Calling conventions the program's compiler spec defines

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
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
list_calling_conventions({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Calling-convention roster from the program's compiler spec: convention names with the default marked — fixture (x86:LE:64): 5 conventions (__stdcall default, MSABI, syscall, processEntry, __thiscall).

Verify:
- A function's recorded convention (get_function_signature / analyze_function) must appear in this roster — entry's processEntry does.

### Near-miss neighbours — when NOT to use this tool

- **`get_function_signature`** — The signature read reports ONE function's convention; this is the spec-level roster of conventions that exist.
- **`list_namespaces`** — Namespaces are symbol organization; conventions are compiler-spec machinery — unrelated censuses.

### Failure modes

- The roster is a property of the language/compiler spec, not of the binary's code — it does not shrink to the conventions actually used.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_calling_conventions 1/1 PASS: 5 conventions listed with default __stdcall; processEntry (entry's convention) is present.

---
## `list_class_members`

Symbols inside one class namespace (paged)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `class` | string | yes | — |
| `limit` | integer | no | — |
| `offset` | integer | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
list_class_members({
  "class": "Global",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Member census for one named class, or an honest partial: when the program defines no such class, status is partial, findings empty, and unknowns[0] names the absence — fixture: no class 'Global' exists (the program defines no classes at all).

Verify:
- Check list_classes first: a partial-with-unknown for an absent class is the contract; a member list is only meaningful for a class the census shows.

### Near-miss neighbours — when NOT to use this tool

- **`list_classes`** — The class census (which classes exist); members is the per-class follow-up — classes first, members second.
- **`list_namespaces`** — Namespaces include class namespaces among others; members are the symbols inside one class.

### Failure modes

- Never fabricate an empty class from the partial answer: the unknown states the class is absent, which is a different fact from 'class exists, no members'.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_class_members 1/1 PASS: for the absent class 'Global' the tool answers partial with a class unknown naming the absence — no empty class is fabricated.

---
## `list_classes`

Class namespaces with member counts (paged)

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
list_classes({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Class census: classes list with total — fixture: empty, total 0 (the native ELF declares no class namespaces).

Verify:
- An empty class census predicts list_class_members' partial-with-unknown for any class name — cite the census, not a guess.

### Near-miss neighbours — when NOT to use this tool

- **`list_namespaces`** — Namespaces are the wider census (class + library + plain namespaces); classes are the class subset with their own tool.
- **`list_class_members`** — Members presupposes a class from this census.

### Failure modes

- total 0 is a true property of a native binary, not missing managed metadata — do not route to the IL2CPP tools for a native target.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_classes 1/1 PASS: the native fixture declares no class namespaces — classes empty with total 0.

---
## `list_external_locations`

External (imported) locations, optionally one library (paged)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `library` | string | no | — |
| `limit` | integer | no | — |
| `offset` | integer | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
list_external_locations({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

External (imported) location census: external_locations list with total, optionally filtered by library — fixture: empty, total 0 (the statically self-contained fixture imports nothing).

Verify:
- Cross-check against binary_overview / get_function_xrefs: a program with imports shows them here AND as EXTERNAL xrefs at their call sites.

### Near-miss neighbours — when NOT to use this tool

- **`get_external_location`** — Single-location lookup by name/address; this is the census form.
- **`list_names`** — All symbols (2 on the fixture, both internal); externals are the imported subset only.

### Failure modes

- Empty externals on a static fixture is exact; on a dynamic binary, empty would be a finding to investigate, not to assume.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_external_locations 1/1 PASS: the self-contained fixture imports nothing — external_locations empty with total 0.

---
## `list_names`

Symbol inventory: addresses, names, types; offset/limit page the retained rows

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `limit` | integer | no | Rows in this page; capped at the inventory's count bound |
| `offset` | integer | no | Retained rows to skip before this page |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
list_names({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Symbol inventory: total plus symbol rows (name, address, source, type) — fixture: 2 symbols: the DEFAULT-source label Elf64_Phdr_ARRAY_00400040 and the IMPORTED function symbol entry.

Verify:
- Reconcile total with binary_overview's symbol count (2) on the same target.

### Near-miss neighbours — when NOT to use this tool

- **`list_namespaces`** — Namespaces organize symbols; list_names is the flat symbol inventory.
- **`get_function_labels`** — Labels inside ONE function's body; list_names is program-wide and covers all symbol types, not just labels.

### Failure modes

- Ghidra dynamic LAB_ display names are not stored symbols and do not appear here — the inventory is stored symbols only.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_names 1/1 PASS: total is 2 symbols — the phdr label and the entry function symbol.

---
## `list_namespaces`

Namespace, class, and library symbols with member counts (paged)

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
list_namespaces({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Namespace census: namespaces list with total — fixture: empty, total 0 (no namespace, class, or library symbols beyond the global scope).

Verify:
- Empty here with a non-empty list_names is coherent: symbols can live in the global scope with no declared namespace.

### Near-miss neighbours — when NOT to use this tool

- **`list_classes`** — Classes are one namespace kind with a dedicated census; list_namespaces is the all-kinds view.
- **`list_names`** — Flat symbols vs the namespace structure that organizes them.

### Failure modes

- Do not read total 0 as 'no symbols' — the global scope is not itself a listed namespace.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_namespaces 1/1 PASS: no namespaces beyond the global scope — namespaces empty with total 0.

## Guardrails

- Preconditions: a Ghidra program is open in the fathom seat and the names/namespaces/classes in play come from the live inventory, not from memory of another program.
- Forbidden: asserting a name's identity across programs from anything but the live program's own inventory; treating an external location as resolved when the read says otherwise.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the program in the seat is not the program the task names — stop and name it.
- Owner-escalation acts: none in the read path; renames belong to the authoring skills and their own authorizations.

## Outputs

- Artefacts: the name-layer readings — symbols, namespaces, classes and members, calling conventions, and external locations — for the program in the seat.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: readings are re-runnable against the same program and reproduce exactly.
- Failure output: the tool's refusal verbatim, naming the target it failed on
