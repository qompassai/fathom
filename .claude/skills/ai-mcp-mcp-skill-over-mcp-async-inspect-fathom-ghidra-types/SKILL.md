---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-ghidra-types
description: >-
  Inspect a Ghidra program's data types: the program inventory and categories,
  the wider valid-type census, search, sizes, struct layouts, enum values, and
  the two validators — with the program-vs-archive distinction (GHIDRA-F1)
  stated wherever it bites. Covers 10 fathom tools, each with a full section
  (call shape, worked example, verification, near-miss neighbours, failure
  modes). Use when a program's data types must be inventoried or searched, a
  type's size or a structure's layout or an enum's values must be read, or a
  type name/expression must be validated before it is used in a prototype, a
  report, or an authoring-side call. Trigger keywords: fathom ghidra data
  types, list_data_types, validate_data_type, get_type_size, struct layout,
  enum values, valid data types, GHIDRA-F1, program types vs builtins.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - get_data_type_size
    - get_enum_values
    - get_struct_layout
    - get_type_size
    - get_valid_data_types
    - list_data_type_categories
    - list_data_types
    - search_data_types
    - validate_data_type
    - validate_data_type_exists
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Ghidra types — inspect and validate data types

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries a
> one-line summary, and its full section (call shape, worked example,
> verification, near-miss neighbours, failure modes, proof) lives in
> `references/tool-catalogue.md`; the layer's coverage index maps each
> tool to this skill. Generated from the tools' live schemas (fathom
> 0.9.9, tools/list of 2026-12-19) plus reviewed operator enrichment.
> Where this file and the live server disagree, the live server
> wins — re-derive with `session_info` and a fresh tools/list.

Ten read tools, one distinction that governs all of them: the PROGRAM data type manager holds few types (10 on the fixture: pulled-in builtins byte/dword and the /ELF structures), while the read-side validators and the type-expression grammar resolve the wider set including archive builtins (136 valid types; 'int' is a 4-byte builtin that exists and validates). The G2 mutation path resolves only against the program set — finding GHIDRA-F1, proven by the suite's deliberate contract FAIL on create_typedef over 'int' — so a read-side 'valid' is never a write-side promise. This skill teaches both sets and which tool answers from which.

## The workflow — how the family composes

1. **Census the program set first.** `list_data_types` (total is the denominator) with `list_data_type_categories` for the tree; the counts must reconcile. This set — and only this set — is what authoring-side mutations can resolve.
2. **Search inside the set, validate beyond it.** `search_data_types` is a case-insensitive substring view over program types (matched/total). For names outside the set, `validate_data_type_exists` and `validate_data_type` / `get_type_size` answer from the wider grammar (archive builtins included): 'int' exists, is valid, and is 4 bytes — while being absent from list_data_types. Report both facts or neither.
3. **Sizes from the right tool.** Named program type → `get_data_type_size` (length + resolved record). Type expression (pointers, arrays, builtins) → `get_type_size` (valid + size, or valid:false + reason and NO size — an invalid expression is a successful call whose verdict lives in the finding).
4. **Composite reads.** `get_struct_layout` for components/offsets/total (undefined regions are part of the answer); `get_enum_values` for values in declaration order with length and path. Both presuppose the type exists — created types come from the authoring sibling skills; this skill reads and verifies them.
5. **The GHIDRA-F1 gate before any write plan.** If a validated type is not in list_data_types, an authoring-side call using it (create_typedef, struct fields, prototypes, apply_data_type) will roll back 'unknown data type' on 0.9.9. Say so at planning time; never present validate_data_type's valid:true as a mutation guarantee.

Read-before-author routing: creating, cloning, or deleting types and categories belongs to the authoring sibling skills. This skill's validators and censuses are the pre-flight and the post-write verification for that work.

## Tool catalogue — one line per tool

The full per-tool sections live in `references/tool-catalogue.md`, in the order below: call shape, worked example, output and verification, near-miss neighbours, failure modes, and proof for every tool. The one-line summaries below are the routing index; the catalogue sections are the contract.

Names the catalogue sections use that this index does not otherwise repeat — error codes, argument and field names, and near-miss neighbour tools: `search_inventory`.

## `get_data_type_size`

Length Ghidra records for one named data type (name or /category/path) Full section: `references/tool-catalogue.md`.

---
## `get_enum_values`

Names and values of one enum data type Full section: `references/tool-catalogue.md`.

---
## `get_struct_layout`

Defined components of a structure or union, with undefined regions Full section: `references/tool-catalogue.md`.

---
## `get_type_size`

Size a type expression denotes ('char *', 'uint[16]'), derived by a stated grammar Full section: `references/tool-catalogue.md`.

---
## `get_valid_data_types`

Built-in and program-defined data type names (paged) Full section: `references/tool-catalogue.md`.

---
## `list_data_type_categories`

Data type categories with type and subcategory counts (paged) Full section: `references/tool-catalogue.md`.

---
## `list_data_types`

Program data types, optionally filtered by category or kind (paged) Full section: `references/tool-catalogue.md`.

---
## `search_data_types`

Case-insensitive substring search over data type paths (paged) Full section: `references/tool-catalogue.md`.

---
## `validate_data_type`

Whether a type expression parses and resolves, with the reason if not Full section: `references/tool-catalogue.md`.

---
## `validate_data_type_exists`

Whether a data type name exists in the program or Ghidra's built-ins Full section: `references/tool-catalogue.md`.

## Guardrails

- Preconditions: the program under inspection is open in the fathom Ghidra seat and the read is program-side or archive-side as the call names — the program-vs-archive distinction (GHIDRA-F1) is stated wherever it bites.
- Forbidden: carrying a builtin or archive type reading as a program type reading, or the reverse; using a type name or expression in a prototype, report, or authoring call before validate_data_type or validate_data_type_exists has passed it; reporting a struct layout or enum values from a different type than the one named.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the type readings — the program inventory and categories, the valid-type census, search results, type sizes, struct layouts, enum values, and the two validators' verdicts.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: sizes, layouts, and enum values quote the program's own data-type manager as returned; a validated name is re-read after validation before it is relied on.
- Failure output: the tool's refusal verbatim, naming the target it failed on
