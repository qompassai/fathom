---
name: ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra
description: >-
  Annotate a Ghidra program through fathom: labels (single and batch),
  comments of every kind (EOL, plate, decompiler, disassembly; single, batch,
  and function-wide clear), and bookmarks — with comment reads proving what is
  stored. Covers 17 fathom tools (full section each): `batch_create_labels`,
  `batch_delete_labels`, `batch_set_comments`, `clear_function_comments`,
  `create_label`, `delete_bookmark`, `delete_label`, `get_comment`,
  `get_plate_comment`, `list_bookmarks`, `rename_data`, `rename_label`,
  `set_bookmark`, `set_comment`, `set_decompiler_comment`,
  `set_disassembly_comment`, `set_plate_comment`. Use when a Ghidra program
  needs labels created, renamed or deleted (singly or in batch), comments set
  or cleared on any surface, a plate comment read or written, or bookmarks
  set, listed or deleted through fathom. Trigger keywords: create_label,
  batch_create_labels, set_comment, set_plate_comment, get_comment,
  list_bookmarks, set_bookmark, rename_label, ghidra annotation, plate
  comment, bookmark.
allowed-tools: Read Grep Glob Bash Write Edit
compatibility: Requires the fathom MCP server (live seat session or installed build) with a Ghidra program open in the seat.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - batch_create_labels
    - batch_delete_labels
    - batch_set_comments
    - clear_function_comments
    - create_label
    - delete_bookmark
    - delete_label
    - get_comment
    - get_plate_comment
    - list_bookmarks
    - rename_data
    - rename_label
    - set_bookmark
    - set_comment
    - set_decompiler_comment
    - set_disassembly_comment
    - set_plate_comment
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom ghidra annotation — labels, comments, bookmarks

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries a
> one-line summary, and its full section (call shape, worked example,
> verification, near-miss neighbours, failure modes, proof) lives in
> `references/tool-catalogue.md`; the layer's coverage index maps each
> tool to this skill. Generated from the tools' live schemas (fathom
> 0.9.9, tools/list of 2026-12-19) plus reviewed operator enrichment.
> Where this file and the live server disagree, the live server
> wins — re-derive with `session_info` and a fresh tools/list.

This family writes the analyst's layer of a Ghidra program: the labels that name addresses, the comments that explain them, and the bookmarks that mark them for return. Three comment surfaces exist and are not interchangeable — listing (disassembly/EOL), plate (the function header), and decompiler — and the family carries both a general typed setter (set_comment with `type`) and kind-pinned siblings that fix the kind in the tool so it cannot be mistyped. The two read tools (get_comment, get_plate_comment) plus list_bookmarks are the family's proof instruments: on a fresh program they return recorded absences (empty lists, total 0), which are the baseline every write is measured against. Symbol discipline matters throughout: rename_label, rename_data and the function renames in the authoring family can all touch names at one address, and they are different names.

## The workflow — how the family composes

**Verify before you write.** Every mutation in this family is execute-class and default-deny (an `allow_tools` grant is required; without one the refusal is `access_denied`, which is a policy answer, not an argument error). Before any write, read the current state with the read-side siblings (the ghidra read family's signature / variables / documentation censuses, or this family's own read tools where it has them) so the write is aimed at a state you have actually seen. After the write, read back: a mutation is proven by its postconditions string AND by the read-back, never by the call's success alone.
**Transaction discipline.** All of these writes run through the transactional G2 path: applied 1, transaction committed, a postconditions finding verifying the recorded effect, and project_hash_before/after (volatile digests — shape only). Any failed precondition rolls the whole transaction back; a rolled-back call leaves the program exactly as it was and must be re-decided from the failure, not retried blind. Batch forms are ONE transaction: read the envelope's applied count as the outcome — a submitted list is not a result, and a partial reading (some entries applied, some refused) is reported as exactly that, never rounded up to success.
3. **Read the baseline first.** `get_comment` / `get_plate_comment` at the address and `list_bookmarks` for the program establish what is stored before you write; on a fresh program the honest baseline is empty. An empty read after a write is a failed write, whatever the write's envelope claimed — and an empty read before it is the control that makes the post-write read meaningful.
4. **Kind discipline for comments.** Choose the surface deliberately: plate for the function header, decompiler for the decompiled view, disassembly/EOL for the listing. Prefer the kind-pinned setters (set_plate_comment, set_decompiler_comment, set_disassembly_comment) over set_comment's `type` argument when the kind is fixed — the pin makes the wrong-surface write unrepresentable.
5. **Batch discipline.** The batch forms are one transaction each: validate entry shapes before submitting (address+name for labels, address+text+type for comments — malformed entries are refused at argument validation, and the address grammar is 1..=16 hex digits, proven by create_label's 'zzzz' refusal), then read `applied` as the outcome and reconcile it against the submitted list entry by entry.
6. **Erase and rename safety.** `clear_function_comments` removes EVERY comment in a function body — census the body's comments first if any carry information; there is no per-kind clear. Renames (rename_label, rename_data) act on symbols via rename_symbol: census which symbol lives at the address before replacing its name, and never rename a label you meant to create fresh.

## Tool catalogue — one line per tool

The full per-tool sections live in `references/tool-catalogue.md`, in the order below: call shape, worked example, output and verification, near-miss neighbours, failure modes, and proof for every tool. The one-line summaries below are the routing index; the catalogue sections are the contract.

Names the catalogue sections use that this index does not otherwise repeat — error codes, argument and field names, and near-miss neighbour tools: `apply_data_type`, `invalid_request`, `new_name`, `rename_function`, `rename_global_variable`, `target_unavailable`.

## `batch_create_labels`

Create labels in one atomic batch (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `batch_delete_labels`

Delete labels in one atomic batch (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `batch_set_comments`

Set comments in one atomic batch (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `clear_function_comments`

Clear every comment inside a function body (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `create_label`

Create a label at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `delete_bookmark`

Delete a bookmark at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `delete_label`

Delete a label at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `get_comment`

Stored comments at one address, optionally of one type Full section: `references/tool-catalogue.md`.

---
## `get_plate_comment`

Stored plate comment at an address or a function's entry Full section: `references/tool-catalogue.md`.

---
## `list_bookmarks`

Bookmarks, optionally filtered by type or category (paged) Full section: `references/tool-catalogue.md`.

---
## `rename_data`

Rename the data symbol at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `rename_label`

Rename the primary label at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `set_bookmark`

Set a bookmark at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `set_comment`

Set a comment (eol/plate/post/pre/repeatable) at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `set_decompiler_comment`

Set the decompiler (EOL) comment at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `set_disassembly_comment`

Set the disassembly (EOL) comment at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `set_plate_comment`

Set the plate comment at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

## Guardrails

- Preconditions: the program in the seat is the program the task names, and the addresses/labels in play are read from the live program before any write.
- Forbidden: annotating a program the task did not name; batch writes whose target set was not enumerated first; clearing function comments outside the function the task names.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or a read-back disagrees with the write that was made — stop and name the pair.
- Owner-escalation acts: annotation of a program outside the calling lane's named-gap authorization stays an Owner act.

## Outputs

- Artefacts: the annotations themselves — labels created/renamed/deleted, comments set or cleared, bookmarks set/listed/deleted — stored in the Ghidra program.
- Homes: the Ghidra program in the fathom seat; this skill writes nothing of its own.
- Formats: the fathom tools' own result shapes; comment kinds are the Ghidra kinds (EOL, plate, decompiler, disassembly).
- Verification: every write is proved by its read (get_comment / get_plate_comment / list_bookmarks) against the same program.
- Failure output: the tool's error verbatim, naming the label, address, or comment surface it failed on.
