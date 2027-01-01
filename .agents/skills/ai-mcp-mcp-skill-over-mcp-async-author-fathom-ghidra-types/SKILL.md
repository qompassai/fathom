---
name: ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-types
description: >-
  Author Ghidra data types through fathom: structs, unions, enums, typedefs,
  pointers, arrays and categories — create, clone, rename, move, delete,
  field-level struct editing, and applying types at addresses, under the
  program-DTM resolution rule (GHIDRA-F1). Covers 15 fathom tools (full
  section each): `add_struct_field`, `apply_data_type`, `clone_data_type`,
  `create_array_type`, `create_data_type_category`, `create_enum`,
  `create_pointer_type`, `create_struct`, `create_typedef`, `create_union`,
  `delete_data_type`, `modify_struct_field`, `move_data_type_to_category`,
  `remove_struct_field`, `rename_data_type`. Use when a Ghidra program needs a
  type created, cloned/renamed/moved/deleted, a struct field added, re-typed
  or removed, a category created, or a type applied at an address. Trigger
  keywords: create_struct, create_typedef, create_enum, create_union,
  add_struct_field, modify_struct_field, apply_data_type, ghidra data types,
  GHIDRA-F1, data type manager.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - add_struct_field
    - apply_data_type
    - clone_data_type
    - create_array_type
    - create_data_type_category
    - create_enum
    - create_pointer_type
    - create_struct
    - create_typedef
    - create_union
    - delete_data_type
    - modify_struct_field
    - move_data_type_to_category
    - remove_struct_field
    - rename_data_type
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom ghidra authoring — data types

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries a
> one-line summary, and its full section (call shape, worked example,
> verification, near-miss neighbours, failure modes, proof) lives in
> `references/tool-catalogue.md`; the layer's coverage index maps each
> tool to this skill. Generated from the tools' live schemas (fathom
> 0.9.9, tools/list of 2026-12-19) plus reviewed operator enrichment.
> Where this file and the live server disagree, the live server
> wins — re-derive with `session_info` and a fresh tools/list.

This family writes the program's data type manager: the composite types (struct, union, enum), the derived types (typedef, pointer, array), the categories that organise them, and the field-level edits that evolve a struct after creation. One rule dominates the family on fathom 0.9.9 — GHIDRA-F1: the G2 mutation path resolves type names ONLY against the program's data type manager (byte, dword, the ELF types), while the read/validate path also resolves archive builtins like int. Every create/apply/set in this family therefore has two type vocabularies — the provable one (program types) and the one that validates but rolls back (archive builtins) — and create_typedef carries the kept contract FAIL that proves it. Layout is the second discipline: structs are packed in declaration order in the proven evals, field edits are fit-checked against the existing layout, and removals shift every later offset.

## The workflow — how the family composes

**Verify before you write.** Every mutation in this family is execute-class and default-deny (an `allow_tools` grant is required; without one the refusal is `access_denied`, which is a policy answer, not an argument error). Before any write, read the current state with the read-side siblings (the ghidra read family's signature / variables / documentation censuses, or this family's own read tools where it has them) so the write is aimed at a state you have actually seen. After the write, read back: a mutation is proven by its postconditions string AND by the read-back, never by the call's success alone.
**Transaction discipline.** All of these writes run through the transactional G2 path: applied 1, transaction committed, a postconditions finding verifying the recorded effect, and project_hash_before/after (volatile digests — shape only). Any failed precondition rolls the whole transaction back; a rolled-back call leaves the program exactly as it was and must be re-decided from the failure, not retried blind. Batch forms are ONE transaction: read the envelope's applied count as the outcome — a submitted list is not a result, and a partial reading (some entries applied, some refused) is reported as exactly that, never rounded up to success.
3. **Program types only (GHIDRA-F1).** Build every type expression from program data types — byte, dword, the ELF types, and types this family has already created in the program. An archive builtin (int) validates on the read path and rolls back here with 'unknown data type: int'; create_typedef's archive-builtin eval is the kept FAIL (GHIDRA-F1) that proves the split. When a design calls for int, typedef a program type instead and record the substitution.
4. **Create in dependency order.** Category before move (`create_data_type_category` → `move_data_type_to_category`); base types before derived types that name them; the struct before its field edits. `clone_data_type` before modifying when the original must survive — the field editors edit in place.
5. **Layout discipline.** Read the layout back after every structural act (the read-side struct-layout census): create_struct's postcondition carries the laid-out length ('struct=ProbeStruct:5') while create_union's is name-only — do not import the struct's shape into the union. `modify_struct_field` fit-checks against the existing packed layout (a wider re-type that does not fit rolls back); `remove_struct_field` and `add_struct_field` shift later offsets, so any offset recorded before the edit is stale until re-read.
6. **Rename/move/delete safety.** Census usages before renaming or deleting a type by name: the envelope reports the act, not the blast radius. Renames stale name-citations in your own records; deletes are unreferenced-check-free — the checking is yours, before the call.

## Tool catalogue — one line per tool

The full per-tool sections live in `references/tool-catalogue.md`, in the order below: call shape, worked example, output and verification, near-miss neighbours, failure modes, and proof for every tool. The one-line summaries below are the routing index; the catalogue sections are the contract.

Names the catalogue sections use that this index does not otherwise repeat — error codes, argument and field names, and near-miss neighbour tools: `artifact_operation_failed`, `base_type`, `delete_function`, `invalid_request`, `new_name`, `new_type`.

## `add_struct_field`

Add a field to a structure (Execute; transactional G2 mutation path) Full section: `references/tool-catalogue.md`.

---
## `apply_data_type`

Apply a data type at an address (Execute; transactional G2 mutation path) Full section: `references/tool-catalogue.md`.

---
## `clone_data_type`

Clone a data type under a new name (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `create_array_type`

Create an array data type (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `create_data_type_category`

Create a data type category path (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `create_enum`

Create an enum data type from name/value pairs (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `create_pointer_type`

Create a pointer data type (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `create_struct`

Create a structure from name/type fields (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `create_typedef`

Create a typedef over a base type (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `create_union`

Create a union from name/type fields (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `delete_data_type`

Delete a program data type (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `modify_struct_field`

Change one structure field's type (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `move_data_type_to_category`

Move a data type into a category (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `remove_struct_field`

Remove one structure field (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `rename_data_type`

Rename a data type (Execute; G2) Full section: `references/tool-catalogue.md`.

## Guardrails

- Preconditions: a Ghidra program is open in the fathom seat, the program is the one the task names, and types are resolved under the program-DTM rule (GHIDRA-F1) before any write.
- Forbidden: creating, deleting or re-typing a data type the task did not name; applying a type at an address without the resolution rule naming it; treating a rename as cosmetic — names are how later reads find the type.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or a read-back disagrees with the write that was made — stop and name the pair.
- Owner-escalation acts: authoring in a program outside the calling lane's named-gap authorization stays an Owner act.

## Outputs

- Artefacts: the authored type state in the Ghidra program — types created/cloned/renamed/moved/deleted, struct fields edited, types applied at addresses.
- Homes: the Ghidra program in the fathom seat; this skill writes nothing of its own.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: every write is verified by read-back against the same program (type, category, and field reads).
- Failure output: the tool's error verbatim, naming the type or address it failed on, with the transaction rolled back.
