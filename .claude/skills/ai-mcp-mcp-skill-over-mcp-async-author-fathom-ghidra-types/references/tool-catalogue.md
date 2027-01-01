# Fathom ghidra authoring — data types — tool catalogue

Contract detail for the 15 tools in
`ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types`; the
SKILL.md body carries routing, workflow, and one-line summaries.
Generated from the live schemas (fathom 0.9.9, tools/list of
2026-12-19) plus reviewed operator enrichment. Where this file and
the live server disagree, the live server wins — re-derive with
`session_info` and a fresh tools/list. Examples below are the eval
suite's calls against its fixture target
`@ref:proof-subject-binary/subject.elf` (hand-crafted minimal
ELF64, entry at 00401000); setup-created artefacts (ProbeStruct,
ProbeTypedef, /ProbeCat) are named where a call depends on them.

## Shared contract — all 15 tools

- Provider `ghidra`, class `execute`, profile packs `ghidra` (and
  `full`). Annotations: readOnlyHint=false, destructiveHint=false,
  openWorldHint=false — hints, not guarantees; the failure modes
  here are the contract.
- Every call takes `target` (string, required): a path under a
  configured target root. All arguments in the table are required;
  strings unless marked integer/array.
- **Default-deny:** with no `allow_tools` grant the call is refused
  `access_denied` naming the default-deny rule and nothing mutates
  (proven verbatim for rename_function; the class rule is uniform
  across the ghidra mutation tools). Do not read the denial as an
  argument error.
- **Transactional G2 envelope:** `applied`, the transaction state,
  a postconditions finding verifying the recorded effect, and
  project_hash_before/after (volatile digests, FORMAT D2
  shape-safe — compare shape, never values). Success is
  `applied`=1, transaction committed, and the exact postcondition
  string in the table; anything else is a rollback, whatever the
  prose says. Any failed precondition rolls the whole transaction
  back — no partial write, program left as it was — and a
  rolled-back call must be re-decided, not retried blind.
- **Read back after writing:** the write is proven by the read-back,
  not the envelope alone. Read-side siblings: signature/variables
  census for functions, layout/enum census for types,
  get_comment/list_bookmarks for annotations,
  get_function_tags/list_function_tags for tags, get_xrefs_* for
  references.
- **GHIDRA-F1 (fathom 0.9.9) — program types only:** the mutation
  path resolves type names ONLY against the program's data type
  manager (byte, dword, the ELF types — the 10 program types).
  An archive builtin the read path happily validates (e.g. `int`)
  rolls back with `artifact_operation_failed`
  'unknown data type: int'. Validation resolving a name does NOT
  make it creatable. This binds every type-naming argument below:
  apply_data_type's `type`, create_array_type/create_pointer_type/
  create_typedef's `base_type`, and create_struct/create_union
  field types. The suite does not prove add_struct_field's `type`
  or modify_struct_field's `new_type` exempt — treat every
  type-naming argument as program-only until a live check says
  otherwise. create_typedef carries the kept contract FAIL that
  proves the split (see its row).

## Tools

| Tool | Arguments (+ `target`) | Suite example → postcondition | Distinguish / notes |
|---|---|---|---|
| `add_struct_field` | `field`, `struct`, `type` | c:byte into ProbeStruct (setup a:byte, b:dword) → `struct_field=ProbeStruct.c` | Grows layout; read layout back. Not `modify_struct_field` (re-types existing) or `remove_struct_field` (inverse, shifts later offsets). |
| `apply_data_type` | `address`, `type` | byte at `00400000` (ELF header start) → `data@400000=byte` | Defines data at an address with an existing program type. Not create_* (makes the type in the DTM) or `rename_data` (renames defined data). Address outside the 1..=16 hex-digit grammar is refused `invalid_request` at validation, no mutation batch runs (proven for create_label, 'zzzz'). |
| `clone_data_type` | `new_name`, `source` | ProbeTypedef → ProbeTypedefClone → `clone=ProbeTypedefClone` | Clone before modifying when the original must survive — modify tools edit in place. Not `rename_data_type` (original renamed) or `move_data_type_to_category` (original re-homed). |
| `create_array_type` | `base_type`, `count` (integer) | byte × 4 → `array=byte[4]` | Repetition of one base type, with count/length. Not `create_pointer_type` (single indirection, no length) or `create_struct` (named fields). |
| `create_data_type_category` | `path` | `/ProbeCat` → `category=/ProbeCat` | The folder types live in, not a type. Create before `move_data_type_to_category` targets it. |
| `create_enum` | `name`, `values` (array of {name, value}) | ProbeEnum [ZERO=0, ONE=1] → `enum=ProbeEnum:2` | Postcondition counts values. Read back with the enum-values census (`get_enum_values`, read family): default 4-byte enum at /ProbeEnum, length 4. Not `create_struct` (field layout). |
| `create_pointer_type` | `base_type` | byte → `pointer=byte *` | Creates the pointer type in the DTM; `apply_data_type` then applies it at an address. Archive-builtin bases (`int *`) roll back (GHIDRA-F1). |
| `create_struct` | `name`, `fields` (array of {name, type}) | ProbeStruct [a:byte, b:dword], laid-out length 5 → `struct=ProbeStruct:5` | Fields laid out sequentially; postcondition carries the length. Not `create_union` (overlapping fields, no length suffix) or `add_struct_field` (grows existing). |
| `create_typedef` | `base_type`, `name` | byte → ProbeTypedef → `typedef=ProbeTypedef` | Plain alias over a base; not `clone_data_type` (copy of existing) or pointer/array constructors — all share GHIDRA-F1. **Kept contract FAIL:** base `int` → IntTypedef rolls back 'unknown data type: int' on 0.9.9 even though `validate_data_type_exists` reports int as an existing 4-byte builtin and the validators resolve it. The FAIL stays against the tool until a fathom fix re-baselines it; byte-class program types are the proven form, int-class archive builtins the known-rolling-back form. |
| `create_union` | `name`, `fields` (array of {name, type}) | ProbeUnion [a:byte, b:dword] → `union=ProbeUnion` | Fields overlap; postcondition is name-only, NO length suffix (unlike struct's `:5`) — GHIDRA-F2 was the cured eval defect that once predicted a suffix. Unions are created whole; `modify_struct_field` edits struct fields. |
| `delete_data_type` | `name` | ProbeTypedef → `data_type!=deleted:ProbeTypedef` | Deletes the whole named type; check references first (xrefs/data census) — the envelope reports only the deletion. Not `remove_struct_field` (one field) or `delete_function` (functions delete by address, types by name). |
| `modify_struct_field` | `field`, `new_type`, `struct` | ProbeStruct.a (setup a:dword, b:dword) → byte → `struct_field_type=ProbeStruct.a=byte` | Re-types in place, fit-checked against the EXISTING packed layout: a wider re-type that does not fit rolls back with a fit error (probe2: byte→dword at offset 0), however preferable a re-layout would be. Not add/remove. |
| `move_data_type_to_category` | `category`, `name` | ProbeTypedef → /ProbeCat → `category_of=ProbeTypedef:/ProbeCat` | Category must exist first (`create_data_type_category`); moving does not improvise it. Not `rename_data_type` (name, not category). |
| `remove_struct_field` | `field`, `struct` | remove b from ProbeStruct → `struct_field!=ProbeStruct.b` | Shifts the layout of everything after the field — offsets recorded earlier are stale until re-read. Not `delete_data_type` (whole type) or `modify_struct_field` (keeps field, new type). |
| `rename_data_type` | `name`, `new_name` | ProbeTypedef → ProbeTypedef2 → `data_type=ProbeTypedef2` | Census usages first if the name is load-bearing; name-citations in your own records go stale. Not `move_data_type_to_category` (category) or `clone_data_type` (keeps original). |

## Proof

Fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19
against fathom 0.9.9: 135 PASS / 1 FAIL. Every tool above is
1/1 PASS except create_typedef at 1/2 — its archive-builtin form
is the deliberate GHIDRA-F1 contract FAIL. Suite and results
paths, per-tool counts, and the GHIDRA-F1/F2 findings are in the
detail file below; do not re-derive proof from this summary.

## Detail Files

- `~/workspace/custom-skills/ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types/references/ground-truth.md` (hatch) — eval provenance (suite/results
  paths on primo, fixture hash), per-tool PASS counts, GHIDRA-F1
  and GHIDRA-F2 findings, modify-fit probe. Open when citing
  proof or checking whether a finding still stands.
- `~/workspace/custom-skills/ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types/references/live-schema.md` (hatch) — mechanical tools/list extract,
  fathom 0.9.9 (2026-12-19), full inputSchema per tool. Open for
  exact schema JSON; regenerate on any version change, never
  hand-edit.
- `~/workspace/custom-skills/ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types/references/touch-map.md` (hatch) — estate touch map for this skill
  (tools, servers, paths). Open when auditing what the skill
  touches.
