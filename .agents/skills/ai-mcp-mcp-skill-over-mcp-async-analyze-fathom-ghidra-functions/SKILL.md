---
name: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions
description: >-
  Read functions in a Ghidra program: the inventory, per-function summary,
  signature, variables, labels, p-code, jump targets, xrefs, call graphs,
  instruction-byte hashes, diff and similarity. Covers 16 fathom tools (full
  section each): `analyze_function`, `diff_functions`,
  `find_similar_functions`, `get_bulk_function_hashes`, `get_bulk_xrefs`,
  `get_entry_points`, `get_function_call_graph`, `get_function_hash`,
  `get_function_jump_targets`, `get_function_labels`, `get_function_pcode`,
  `get_function_signature`, `get_function_variables`, `get_function_xrefs`,
  `get_full_call_graph`, `list_functions`. Use when a program's functions must
  be inventoried, one function understood (signature, variables, p-code,
  references), call relationships mapped, or functions identified, diffed, or
  matched across programs by instruction-byte hashes. Trigger keywords: fathom
  ghidra functions, list_functions, analyze_function, get_function_hash,
  p-code, call graph, diff_functions, find_similar_functions, entry points.
allowed-tools: Read Grep Glob Bash Write Edit
compatibility: Requires the fathom MCP server (live seat session or installed build) with a Ghidra program open in the seat.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - analyze_function
    - diff_functions
    - find_similar_functions
    - get_bulk_function_hashes
    - get_bulk_xrefs
    - get_entry_points
    - get_function_call_graph
    - get_function_hash
    - get_function_jump_targets
    - get_function_labels
    - get_function_pcode
    - get_function_signature
    - get_function_variables
    - get_function_xrefs
    - get_full_call_graph
    - list_functions
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Ghidra functions — per-function analysis reads

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries a
> one-line summary, and its full section (call shape, worked example,
> verification, near-miss neighbours, failure modes, proof) lives in
> `references/tool-catalogue.md`; the layer's coverage index maps each
> tool to this skill. Generated from the tools' live schemas (fathom
> 0.9.9, tools/list of 2026-12-19) plus reviewed operator enrichment.
> Where this file and the live server disagree, the live server
> wins — re-derive with `session_info` and a fresh tools/list.

Sixteen read tools over one analysed program. They divide into the inventory (list_functions, get_entry_points), the per-function reads (analyze_function as the composite summary; signature, variables, labels, p-code, jump targets as the focused reads), the reference reads (get_function_xrefs, get_bulk_xrefs, both call graphs), and the identity reads (get_function_hash, get_bulk_function_hashes, diff_functions, find_similar_functions — all keyed on the SHA-256 over instruction bytes in address order). Precondition: the project is opened and analyzed (the projects skill); a DEFAULT-source signature means no prototype was ever set, and several honest empties (no labels, no variables, no jumps) are properties of the fixture's single straight-line entry function, proven as such by the ghidra suite (RUN 2026-12-19, fathom 0.9.9).

## The workflow — how the family composes

1. **Survey before target.** `list_functions` paged until `more` is false (a limit of 0 refuses invalid_request — never clamped), and `get_entry_points` for the externally reachable subset. Counts cited downstream come from the completed inventory, never from a first page.
2. **Target with the summary, then focus.** `analyze_function` (default summary view: counts and sizes, no rows, no C) orients; the focused reads answer the actual question — `get_function_signature` (+ its source: DEFAULT means placeholder), `get_function_variables` (three distinct views: listing parameters, listing locals, decompiler symbols), `get_function_labels` (stored symbols only — dynamic LAB_ names do not appear), `get_function_pcode` (raw ops; `high` for the high form), `get_function_jump_targets`.
3. **References in the right scope.** One function: `get_function_xrefs` (to/from with counts). Many addresses in one engine run: `get_bulk_xrefs`. Call edges only: `get_function_call_graph` (bounded by depth/direction) or `get_full_call_graph` — whose status is partial BY DESIGN, its indirect_calls unknown carried into every report: no edge never proves no call.
4. **Identity by hash.** `get_function_hash` / `get_bulk_function_hashes` give the SHA-256 over instruction bytes in address order; the two must agree for the same function, and that digest is what `diff_functions` (two named functions, hash + documentation fields) and `find_similar_functions` (hash search across programs) compare. Hash equality is a byte-identity claim, not semantic equivalence. An unknown function name refuses invalid_request — no hash is ever fabricated.

Read-before-author routing: this skill never writes. Setting a prototype, renaming, creating or deleting a function, or applying documentation from another program belongs to the authoring sibling skills; reads here (especially signature source and the hash) are the before/after evidence those writes are verified against.

## Tool catalogue — one line per tool

The full per-tool sections live in `references/tool-catalogue.md`, in the order below: call shape, worked example, output and verification, near-miss neighbours, failure modes, and proof for every tool. The one-line summaries below are the routing index; the catalogue sections are the contract.

Names the catalogue sections use that this index does not otherwise repeat — error codes, argument and field names, and near-miss neighbour tools: `disassemble_bytes`, `list_names`, `search_instructions`, `search_inventory`, `source_function`, `target_function`.

## `analyze_function`

Function dossier: identity, counts, and call-graph size by default; detail "complete" adds the listing, bounded decompile, callers, and callees Full section: `references/tool-catalogue.md`.

---
## `diff_functions`

Diff one function in each of two binaries: hashes and the documentation fields that differ (G3) Full section: `references/tool-catalogue.md`.

---
## `find_similar_functions`

Find target functions sharing a source function's hash (exact match; ambiguity is flagged, never guessed) (G3) Full section: `references/tool-catalogue.md`.

---
## `get_bulk_function_hashes`

Every function's SHA-256 hash (instruction bytes, address order) for cross-binary matching (G3) Full section: `references/tool-catalogue.md`.

---
## `get_bulk_xrefs`

References to and from up to 32 addresses in one engine run Full section: `references/tool-catalogue.md`.

---
## `get_entry_points`

External entry points (exports and the program entry; paged) Full section: `references/tool-catalogue.md`.

---
## `get_function_call_graph`

Call-graph neighborhood of one function to a bounded depth Full section: `references/tool-catalogue.md`.

---
## `get_function_hash`

One function's SHA-256 hash (instruction bytes, address order) (G3) Full section: `references/tool-catalogue.md`.

---
## `get_function_jump_targets`

Jump instructions in a function and their resolved targets Full section: `references/tool-catalogue.md`.

---
## `get_function_labels`

Label symbols stored inside a function body Full section: `references/tool-catalogue.md`.

---
## `get_function_pcode`

Raw p-code per instruction, or the decompiler's high p-code (paged) Full section: `references/tool-catalogue.md`.

---
## `get_function_signature`

One function's signature: prototype string, return type, and parameters (G3) Full section: `references/tool-catalogue.md`.

---
## `get_function_variables`

Listing parameters and locals, plus the decompiler's variables Full section: `references/tool-catalogue.md`.

---
## `get_function_xrefs`

References into a function's entry and out of its instructions Full section: `references/tool-catalogue.md`.

---
## `get_full_call_graph`

Every resolved call edge in the program (paged) Full section: `references/tool-catalogue.md`.

---
## `list_functions`

Function inventory with classifications and signatures; offset/limit page the retained rows Full section: `references/tool-catalogue.md`.

## Guardrails

- Preconditions: a Ghidra program is open in the fathom seat and the function addresses in play come from the live inventory, not from memory of another program.
- Forbidden: asserting a function's identity across programs from anything but the instruction-byte hash route this skill names; treating a similarity score as an identity verdict.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the program in the seat is not the program the task names — stop and name it.
- Owner-escalation acts: none in the read path; writes to the program belong to the authoring/annotation skills and their own authorizations.

## Outputs

- Artefacts: the function inventory and per-function readings (summary, signature, variables, labels, p-code, jump targets, xrefs, call graphs, instruction-byte hashes) and any diff or similarity result.
- Homes: the calling lane's record home; this skill writes nothing of its own.
- Formats: the fathom tools' own result shapes, with addresses and hashes quoted exactly as returned.
- Verification: hash and xref results are re-runnable against the same program and reproduce exactly; cross-program matches cite the instruction-byte hash they rest on.
- Failure output: the tool's error verbatim, naming the function or address it failed on.
