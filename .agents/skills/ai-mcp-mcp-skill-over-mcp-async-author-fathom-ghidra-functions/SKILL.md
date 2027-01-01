---
name: ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions
description: >-
  Author functions in a Ghidra program through fathom: create and delete
  functions, set prototypes and no-return, rename functions/globals/variables,
  and type parameters, locals and decompiler variables — every write
  transactional, verified by read-back. Covers 14 fathom tools (full section
  each): `create_function`, `create_function_signature`, `delete_function`,
  `find_next_undefined_function`, `rename_function`,
  `rename_function_by_address`, `rename_global_variable`, `rename_variable`,
  `set_decompiler_variable_type`, `set_function_no_return`,
  `set_function_prototype`, `set_local_variable_type`, `set_parameter_type`,
  `validate_function_prototype`. Use when a Ghidra program needs functions
  created or deleted, a prototype set or validated, a function marked
  no-return, or any of them renamed or re-typed. Trigger keywords:
  create_function, set_function_prototype, validate_function_prototype,
  rename_function, rename_variable, set_function_no_return, ghidra function
  authoring, GHIDRA-F1.
allowed-tools: Read Grep Glob Bash Write Edit
compatibility: Requires the fathom MCP server (live seat session or installed build) with a Ghidra program open in the seat.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - create_function
    - create_function_signature
    - delete_function
    - find_next_undefined_function
    - rename_function
    - rename_function_by_address
    - rename_global_variable
    - rename_variable
    - set_decompiler_variable_type
    - set_function_no_return
    - set_function_prototype
    - set_local_variable_type
    - set_parameter_type
    - validate_function_prototype
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom ghidra authoring — functions, prototypes, variables

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries a
> one-line summary, and its full section (call shape, worked example,
> verification, near-miss neighbours, failure modes, proof) lives in
> `references/tool-catalogue.md`; the layer's coverage index maps each
> tool to this skill. Generated from the tools' live schemas (fathom
> 0.9.9, tools/list of 2026-12-19) plus reviewed operator enrichment.
> Where this file and the live server disagree, the live server
> wins — re-derive with `session_info` and a fresh tools/list.

This family writes the function layer of a Ghidra program: what functions exist, what they are called, what their signatures claim, and how their variables are named and typed. The tools split into three shapes: function lifecycle (create/delete, plus the read scout for undefined bytes), signature authoring (set/validate prototype, no-return, signature data types), and name/type editing (renames and the variable typers). Two disciplines govern everything here. First, the variable tools do not address functions by name — they address the function by its entry address, and the variables they edit exist only because a prototype created them, so prototype work precedes variable work. Second, validate_function_prototype is this family's read-side gate and it is NOT a guarantee: the validation path resolves archive builtins (int) that the G2 mutation path cannot commit on 0.9.9 (GHIDRA-F1) — a clean validation of an int-bearing prototype is a true statement about the prototype and a false promise about the set.

## The workflow — how the family composes

**Verify before you write.** Every mutation in this family is execute-class and default-deny (an `allow_tools` grant is required; without one the refusal is `access_denied`, which is a policy answer, not an argument error). Before any write, read the current state with the read-side siblings (the ghidra read family's signature / variables / documentation censuses, or this family's own read tools where it has them) so the write is aimed at a state you have actually seen. After the write, read back: a mutation is proven by its postconditions string AND by the read-back, never by the call's success alone.
**Transaction discipline.** All of these writes run through the transactional G2 path: applied 1, transaction committed, a postconditions finding verifying the recorded effect, and project_hash_before/after (volatile digests — shape only). Any failed precondition rolls the whole transaction back; a rolled-back call leaves the program exactly as it was and must be re-decided from the failure, not retried blind. Batch forms are ONE transaction: read the envelope's applied count as the outcome — a submitted list is not a result, and a partial reading (some entries applied, some refused) is reported as exactly that, never rounded up to success.
3. **Scout before creating.** `find_next_undefined_function` (read) reports where executable bytes remain uncovered; an honest `found: false` on a covered program is a result, not a prompt to invent an address. `create_function` needs an address inside a memory block's initialized bytes — outside any block it rolls back with 'function not created'.
4. **Prototype before variables.** The rename/type variable tools address the function by its entry address (00401000 in the proven evals) and operate on variables a prototype created: the proven sequence is `set_function_prototype` ('byte entry(byte x)') first, then `rename_variable` / `set_parameter_type` (by index) / `set_local_variable_type` / `set_decompiler_variable_type` (by name). On a fresh import the variables census is empty and there is nothing to rename.
5. **Validate, then discount the validation correctly.** Run `validate_function_prototype` before any set — but only program data types (byte, dword, the ELF types) are committable on 0.9.9; archive builtins in the signature roll the set back under GHIDRA-F1 even after a clean validation.
6. **Rename safety.** A rename replaces a name other records may cite: census the function/symbol first (which name lives at the address — function, label and global symbol are different names that can share one address), prefer `rename_function_by_address` when the current name is unknown or untrusted, and read back the postcondition ('function@401000=renamed_entry' form) before building on the new name. `set_function_no_return` is a rename-class commitment too: it changes how every caller is read downstream, so verify the function's exits first.

## Tool catalogue — one line per tool

The full per-tool sections live in `references/tool-catalogue.md`, in the order below: call shape, worked example, output and verification, near-miss neighbours, failure modes, and proof for every tool. The one-line summaries below are the routing index; the catalogue sections are the contract.

Names the catalogue sections use that this index does not otherwise repeat — error codes, argument and field names, and near-miss neighbour tools: `artifact_operation_failed`, `clear_function_comments`, `create_struct`, `invalid_request`, `new_name`, `rename_data`, `rename_label`, `target_unavailable`.

## `create_function`

Create a function at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `create_function_signature`

Create a function-signature data type from a prototype (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `delete_function`

Delete the function at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `find_next_undefined_function`

Next instructions (at or after 'start') that no function body covers Full section: `references/tool-catalogue.md`.

---
## `rename_function`

Rename a function by its address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `rename_function_by_address`

Rename the function at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `rename_global_variable`

Rename the global symbol at an address (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `rename_variable`

Rename a function variable (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `set_decompiler_variable_type`

Set a decompiler variable's type (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `set_function_no_return`

Mark a function as no-return (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `set_function_prototype`

Set a function's prototype from a C signature (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `set_local_variable_type`

Set a local variable's type (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `set_parameter_type`

Set one parameter's type by index (Execute; G2) Full section: `references/tool-catalogue.md`.

---
## `validate_function_prototype`

Whether a C prototype's return and parameter types resolve in the program Full section: `references/tool-catalogue.md`.

## Guardrails

- Preconditions: the program in the seat is the program the task names; a prototype is validated (validate_function_prototype) before it is set, and the affected functions are read from the live program first.
- Forbidden: deleting or re-typing a function the task did not name; setting an unvalidated prototype; treating a rename as cosmetic — names are how later reads find the function.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or a read-back disagrees with the write that was made — stop and name the pair.
- Owner-escalation acts: authoring in a program outside the calling lane's named-gap authorization stays an Owner act.

## Outputs

- Artefacts: the authored state in the Ghidra program — functions created or deleted, prototypes and no-return flags set, functions/globals/variables renamed or re-typed.
- Homes: the Ghidra program in the fathom seat; this skill writes nothing of its own.
- Formats: the fathom tools' own result shapes; every write is transactional.
- Verification: every write is verified by read-back against the same program (signature, prototype, name, and type reads).
- Failure output: the tool's error verbatim, naming the function or variable it failed on, with the transaction rolled back.
