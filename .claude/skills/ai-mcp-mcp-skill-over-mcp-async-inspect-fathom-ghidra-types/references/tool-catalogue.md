# Fathom Ghidra types — inspect and validate data types — full tool sections

> The full per-tool sections for `ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types`, generated with
> the skill body from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. The
> SKILL.md body carries the routing, the workflow, and a one-line
> summary per tool; the sections below are the contract detail.
> Where this file and the live server disagree, the live server
> wins — re-derive with `session_info` and a fresh tools/list.

## `get_data_type_size`

Length Ghidra records for one named data type (name or /category/path)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `name` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_data_type_size({
  "name": "dword",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Size finding for a NAMED program data type: length in bytes plus the resolved type record (kind, source) — fixture: dword length 4, kind builtin, source program.

Verify:
- Cross-check against list_data_types: the named type must be a program type with the same recorded size.

### Near-miss neighbours — when NOT to use this tool

- **`get_type_size`** — get_type_size sizes a type EXPRESSION under the expression grammar (archive builtins like int resolve there); get_data_type_size looks up a named type in the PROGRAM's data type manager only — the distinction behind GHIDRA-F1.
- **`validate_data_type_exists`** — Existence is a bool + record; this tool is the size read for a type you already know exists.

### Failure modes

- Archive builtins that are not program types (e.g. int) are outside this tool's resolution set — route those to get_type_size / validate_data_type instead of reading a miss as 'type does not exist'.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_data_type_size 1/1 PASS: dword resolves to the program builtin record with length 4.

---
## `get_enum_values`

Names and values of one enum data type

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `name` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_enum_values({
  "name": "ProbeEnum",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19); the named type was created by the same eval's chained setup in one sandbox (suite ground truth of record).

### Output and verification

Enum reading: the enum's values in declaration order (name/value pairs), its length, and its category path — fixture (setup-created ProbeEnum): ZERO=0, ONE=1, length 4 at /ProbeEnum.

Verify:
- Values must reconcile with the creating declaration; order is declaration order, not numeric order.

### Near-miss neighbours — when NOT to use this tool

- **`list_data_types`** — The inventory can confirm the enum exists and its kind; get_enum_values is the value-level read.
- **`get_struct_layout`** — Struct layout is offsets/length for composites; enums have values, not components.

### Failure modes

- An enum created by an authoring-side call must exist first — this read does not create or default one.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_enum_values 1/1 PASS: the setup-created ProbeEnum holds exactly ZERO=0 and ONE=1 in declaration order, length 4 at path /ProbeEnum.

---
## `get_struct_layout`

Defined components of a structure or union, with undefined regions

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `name` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_struct_layout({
  "name": "ProbeStruct",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19); the named type was created by the same eval's chained setup in one sandbox (suite ground truth of record).

### Output and verification

Layout record for a named structure: components with field name, type, and offset, total length, and any undefined regions — fixture (setup-created ProbeStruct): a:byte@0, b:dword@1, length 5, no undefined regions (packed in declaration order, no padding).

Verify:
- Component offsets + sizes must sum/reconcile to the total length; undefined regions, when present, are part of the answer, not noise.

### Near-miss neighbours — when NOT to use this tool

- **`get_data_type_size`** — Size gives the total length only; layout gives the per-component offsets that explain it.
- **`get_enum_values`** — Enums carry values; structures carry components — do not ask layout for an enum's members.

### Failure modes

- Layout is the PROGRAM type's recorded layout; it does not re-derive alignment from a C declaration you supply.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_struct_layout 1/1 PASS: ProbeStruct lays out as a:byte@0 and b:dword@1, total length 5 with no undefined regions.

---
## `get_type_size`

Size a type expression denotes ('char *', 'uint[16]'), derived by a stated grammar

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
| `type` | string | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
get_type_size({
  "target": "@ref:proof-subject-binary/subject.elf",
  "type": "int"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Type-expression verdict finding: valid (bool), size when valid, the resolved base type, and a naming reason when invalid — fixture: 'int' valid, size 4 (64-bit program, pointer size 8); 'bogus_type' valid false with the reason and NO size.

Verify:
- For program types, cross-check size against get_data_type_size; for archive builtins this tool (and validate_data_type) is the read of record.

### Near-miss neighbours — when NOT to use this tool

- **`get_data_type_size`** — Named-program-type lookup only; get_type_size parses EXPRESSIONS (pointers, arrays, archive builtins) under the stated grammar.
- **`validate_data_type`** — validate_data_type returns the same verdict family (valid/size/reason); get_type_size is the size-focused read — when both exist for a claim, cite the one you ran.

### Failure modes

- An invalid expression is a successful call with valid:false in the finding — never read envelope success as 'the type is fine', and never invent a size for the invalid case.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_type_size 2/2 PASS: 'int' valid with size 4 under the type-expression grammar, plus the adversarial case — 'bogus_type' reports valid false with the reason and no fabricated size.

---
## `get_valid_data_types`

Built-in and program-defined data type names (paged)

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
get_valid_data_types({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

The valid-type census: types usable for the program (Ghidra built-ins plus the program's own types), paged in name order with matched reporting the full count — fixture: matched 136, default page 100 beginning with AIFF-Sound.

Verify:
- Page to matched before claiming the valid set; reconcile the program-type subset against list_data_types (10 on the fixture).

### Near-miss neighbours — when NOT to use this tool

- **`list_data_types`** — list_data_types is the PROGRAM manager's 10 types only; get_valid_data_types is the wider 136-type valid set (builtins + program) — citing one count for the other is the standing error.
- **`validate_data_type`** — Validation answers for ONE expression; this is the census of everything valid.

### Failure modes

- The first 100-row page is not the valid set; matched (136) is the denominator.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_valid_data_types 1/1 PASS: matched is 136 valid types, the default page returns 100 in name order beginning with AIFF-Sound.

---
## `list_data_type_categories`

Data type categories with type and subcategory counts (paged)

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
list_data_type_categories({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Category census of the program's data type manager: category paths with type counts and subcategory counts — fixture: '/' with 6 types + 1 subcategory, '/ELF' with the 4 ELF loader types.

Verify:
- Category type counts must reconcile with list_data_types' total (10 on the fixture).

### Near-miss neighbours — when NOT to use this tool

- **`list_data_types`** — Types themselves, optionally filtered by category; categories are the tree the types live in.
- **`search_data_types`** — Search matches type paths by substring across categories; the category census is the structural view.

### Failure modes

- Root '/' counts are the manager's own accounting — do not sum categories naively where subcategories nest.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_data_type_categories 1/1 PASS: two categories — '/' (6 types, 1 subcategory) and '/ELF' (4 types).

---
## `list_data_types`

Program data types, optionally filtered by category or kind (paged)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `category` | string | no | — |
| `kind` | string (enum: array, builtin, enum, function_definition, other, pointer, structure, typedef, union) | no | — |
| `limit` | integer | no | — |
| `offset` | integer | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
list_data_types({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Program data type inventory: total plus rows (name, kind, category path, size) — fixture: exactly 10 types: pulled-in builtins (byte, byte[7], dword, …) and the /ELF structures (Elf64_Ehdr, Elf64_Phdr, …). Archive builtins such as int are NOT program types.

Verify:
- Reconcile total with list_data_type_categories' counts; spot-check a size with get_data_type_size.

### Near-miss neighbours — when NOT to use this tool

- **`get_valid_data_types`** — The valid set is 136 (builtins + program); this inventory is the program manager's 10 — the GHIDRA-F1 distinction: the mutation path resolves only against THIS set, the read validators against the wider one.
- **`search_data_types`** — Search is a filtered view over this inventory (query + matched/total); list is the unfiltered census.

### Failure modes

- Absence of 'int' here does NOT mean int is invalid — validate_data_type_exists proves it exists as an archive builtin; the two sets answer different questions.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_data_types 1/1 PASS: total is 10 program data types — byte and dword present as program builtins, Elf64_Ehdr a structure; archive builtins are not program types.

---
## `search_data_types`

Case-insensitive substring search over data type paths (paged)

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
| `query` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
search_data_types({
  "query": "Elf",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Filtered type census: matched count against the inventory total, with matching type rows — fixture: query 'Elf' matches 4 of 10 (the /ELF types incl. the Elf_ProgramHeaderType enum), case-insensitive substring over data type paths.

Verify:
- matched/total must reconcile with list_data_types' total on the same target.

### Near-miss neighbours — when NOT to use this tool

- **`list_data_types`** — Unfiltered inventory; search is the query view over it.
- **`search_inventory`** — search_inventory searches functions/symbols/strings — never data types; type questions route here.

### Failure modes

- Search covers program types only (the 10) — a miss does not prove a builtin does not exist; validate_data_type_exists covers the archive.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). search_data_types 1/1 PASS: 'Elf' matches 4 of the program's 10 types, all four /ELF data types including the program-header enum.

---
## `validate_data_type`

Whether a type expression parses and resolves, with the reason if not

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
| `type` | string | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
validate_data_type({
  "target": "@ref:proof-subject-binary/subject.elf",
  "type": "int"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Validation verdict finding for a type expression: valid (bool), size when valid, reason null on success / naming the failure on invalid — fixture: 'int' valid, size 4; 'bogus_type' valid false with the reason in the finding (a successful call).

Verify:
- Pair with validate_data_type_exists when the question is existence of a NAME rather than parseability of an EXPRESSION.

### Near-miss neighbours — when NOT to use this tool

- **`get_type_size`** — Same expression grammar, size-focused; validate_data_type is the verdict-focused form (valid + reason).
- **`validate_data_type_exists`** — Exists answers about a named type (program or archive); validate answers whether an expression parses and resolves.

### Failure modes

- valid:true here does NOT promise an authoring-side mutation can use the type: the G2 mutation path resolves only program types (GHIDRA-F1 — create_typedef over 'int' rolls back 'unknown data type'). Never sell a read-side validation as a write-side guarantee.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). validate_data_type 2/2 PASS: 'int' valid with size 4 and reason null, plus the adversarial case — 'bogus_type' reported valid false with the naming reason, as data in the finding.

---
## `validate_data_type_exists`

Whether a data type name exists in the program or Ghidra's built-ins

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `name` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
validate_data_type_exists({
  "name": "int",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Existence finding for a named type: exists (bool) with the resolved type record attached when true — fixture: 'int' exists, the 4-byte Ghidra builtin record.

Verify:
- An exists:true for an archive builtin must be read alongside list_data_types before any mutation is planned — existence is wider than the program set (GHIDRA-F1).

### Near-miss neighbours — when NOT to use this tool

- **`validate_data_type`** — Expression validation (parse + resolve + size); exists is the named-type question with the resolved record.
- **`search_data_types`** — Search covers program types only; exists also covers archive builtins — a search miss is not an existence proof either way.

### Failure modes

- exists:true for 'int' coexists with its absence from list_data_types — reporting either fact alone misleads.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). validate_data_type_exists 1/1 PASS: 'int' exists as the 4-byte Ghidra builtin, exists true with the resolved type record attached.
