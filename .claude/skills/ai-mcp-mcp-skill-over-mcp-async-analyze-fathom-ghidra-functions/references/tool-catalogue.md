# Fathom Ghidra functions — per-function analysis reads — full tool sections

> The full per-tool sections for `ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-ghidra-functions`, generated with
> the skill body from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. The
> SKILL.md body carries the routing, the workflow, and a one-line
> summary per tool; the sections below are the contract detail.
> Where this file and the live server disagree, the live server
> wins — re-derive with `session_info` and a fresh tools/list.

## `analyze_function`

Function dossier: identity, counts, and call-graph size by default; detail "complete" adds the listing, bounded decompile, callers, and callees

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `detail` | string (enum: complete, summary) | no | View over the retained export; summary is the default |
| `function` | string | yes | — |
| `target` | string | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
analyze_function({
  "function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

A multi-finding summary envelope: function finding (name, entry address, body_size, calling convention, signature), listing finding (instruction_count, rows only at fuller detail), call-graph finding (caller/callee counts), references_to count, and a decompile finding (byte size; C text only at fuller detail).

Verify:
- Cross-check references_to against get_function_xrefs and the hash (at fuller detail) against get_function_hash — the summary must agree with the dedicated reads.
- Need rows, C, or p-code? Raise detail or route to get_function_pcode / the decompile-bearing reads; do not reconstruct them from the summary counts.

### Near-miss neighbours — when NOT to use this tool

- **`get_function_signature`** — get_function_signature returns ONLY the prototype facts; analyze_function is the composite summary (listing + graph + xrefs + decompile size) in one call.
- **`get_function_pcode`** — get_function_pcode returns the raw p-code ops themselves; analyze_function reports counts and sizes, not ops.

### Failure modes

- The default view is a SUMMARY: instruction_count 5 with no rows and a 58-byte decompile size with no C are complete answers at this detail, not truncation.
- Cost on very large functions: fathom re-opens the project headless per call, and one analyze_function call on a ~129 KB mega-function measured ~34 s (R-G4-1 lane, 2026-12-22; evidence: hatch `~/workspace/lanhua-rg41-ghidra-20261222/RECORD.md` §7). Budget batch campaigns accordingly; triage with the summary view.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). analyze_function 1/1 PASS: entry summary — entry at 00401000, body_size 11, processEntry, 5 instructions counted, 0 callers/callees, references_to 2, decompile 58 bytes.

---
## `diff_functions`

Diff one function in each of two binaries: hashes and the documentation fields that differ (G3)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `source` | string | yes | Documented binary: path under a configured target root |
| `source_function` | string | yes | — |
| `target` | string | yes | Path under a configured target root |
| `target_function` | string | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
diff_functions({
  "source": "@ref:proof-subject-binary/subject.elf",
  "source_function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf",
  "target_function": "entry"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Comparison record: hash_equal (instruction-byte hashes compared) and a differences list over documentation fields.

Verify:
- Self-diff is the calibration: diffing a function against itself must return hash_equal true with empty differences before any cross-binary diff is trusted.

### Near-miss neighbours — when NOT to use this tool

- **`find_similar_functions`** — find_similar_functions SEARCHES a target program for hash matches of one function; diff_functions compares two NAMED functions field by field.
- **`compare_programs_documentation (authoring-side family)`** — That compares whole-program documentation completeness; diff_functions is one function pair.

### Failure modes

- hash_equal compares instruction bytes only — equal hashes do not prove equal documentation; read the differences list.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). diff_functions 1/1 PASS: entry vs itself — instruction-byte hashes equal (e9d7d898…), no documentation fields differ.

---
## `find_similar_functions`

Find target functions sharing a source function's hash (exact match; ambiguity is flagged, never guessed) (G3)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `function` | string | yes | — |
| `source` | string | yes | Documented binary: path under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
find_similar_functions({
  "function": "entry",
  "source": "@ref:proof-subject-binary/subject.elf",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Match list for the source function's instruction-byte hash within the target program, with an ambiguous flag (fixture: exactly one exact match — entry itself).

Verify:
- Confirm a match's hash against get_function_hash on the target side before treating it as the same function.

### Near-miss neighbours — when NOT to use this tool

- **`diff_functions`** — diff_functions compares two functions you name; find_similar_functions discovers candidates by hash when you do not know the target-side name.
- **`get_bulk_function_hashes`** — The bulk hash census lets you match offline across many functions; find_similar_functions is the targeted one-function query.

### Failure modes

- Hash equality is byte identity of instructions, not semantic equivalence — an exact match claim is a hash claim.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). find_similar_functions 1/1 PASS: entry hash-matches exactly one function in the same subject (itself, e9d7d898…), ambiguous false.

---
## `get_bulk_function_hashes`

Every function's SHA-256 hash (instruction bytes, address order) for cross-binary matching (G3)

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
get_bulk_function_hashes({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

One hash entry per function: name, entry address, SHA-256 over concatenated instruction bytes in address order, algorithm named (fixture: exactly one entry, entry = e9d7d898…).

Verify:
- Spot-check one entry against get_function_hash — bulk and single reads must carry the identical digest for the same function.

### Near-miss neighbours — when NOT to use this tool

- **`get_function_hash`** — get_function_hash is the single-function read; the bulk form is one engine run for the whole program — prefer bulk for censuses, single for spot verification.
- **`get_bulk_xrefs`** — Same bulk shape, different fact: xrefs per address, not hashes per function.

### Failure modes

- Digests are over instruction bytes in address order — not file bytes, not body bytes with data interleaved.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_bulk_function_hashes 1/1 PASS: exactly one function hash returned, entry's e9d7d898… SHA-256 over instruction bytes, algorithm named.

---
## `get_bulk_xrefs`

References to and from up to 32 addresses in one engine run

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `addresses` | array | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_bulk_xrefs({
  "addresses": [
    "00401000"
  ],
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Per-address reference sets in one engine run: references_from and references_to with reference types and source addresses (fixture for 00401000: from empty; to = EXTERNAL entry-point ref + DATA ref from 00400018, the e_entry field).

Verify:
- Cross-check one address against get_function_xrefs when the address is a function entry — counts must agree.

### Near-miss neighbours — when NOT to use this tool

- **`get_function_xrefs`** — get_function_xrefs is function-scoped (resolves a function, counts both directions); get_bulk_xrefs is address-scoped and batches many addresses in one run.

### Failure modes

- An address with no references returns empty sets — a recorded absence, not a failed lookup.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_bulk_xrefs 1/1 PASS: for 00401000, references_from empty and references_to holds the EXTERNAL entry-point ref and the DATA ref from 00400018.

---
## `get_entry_points`

External entry points (exports and the program entry; paged)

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
get_entry_points({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Entry-point census: total plus rows (address, name, is_function) — fixture: total 1, the program entry = function entry at 00401000 from the ELF e_entry.

Verify:
- The entry-point address should resolve as a function (list_functions) and carry the EXTERNAL xref get_function_xrefs reports.

### Near-miss neighbours — when NOT to use this tool

- **`list_functions`** — list_functions is the whole function inventory; get_entry_points is only the externally reachable entries — a function can exist without being an entry point.
- **`search_inventory`** — search_inventory finds names by substring; it is not an entry-point census.

### Failure modes

- total counts external entry points, not functions — do not cite it as the function count.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_entry_points 1/1 PASS: exactly one external entry point, entry at 00401000, is_function true.

---
## `get_function_call_graph`

Call-graph neighborhood of one function to a bounded depth

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `depth` | integer | no | — |
| `direction` | string (enum: both, callees, callers) | no | — |
| `function` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_function_call_graph({
  "function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Neighborhood graph for one function: nodes and edges over resolved call references, bounded by depth (default 2) and direction (default both) — fixture: the single root node entry, zero edges.

Verify:
- An empty edge set means no RESOLVED call references — check get_full_call_graph's indirect_calls unknown before claiming a function calls nothing in a larger program.

### Near-miss neighbours — when NOT to use this tool

- **`get_full_call_graph`** — get_full_call_graph is the whole-program graph (with the indirect_calls unknown); this tool is one function's bounded neighborhood.
- **`get_function_xrefs`** — xrefs include DATA and EXTERNAL references, not just calls; the call graph carries call edges only.

### Failure modes

- Depth/direction defaults shape the answer: a depth-2 both-directions neighborhood is not the transitive closure.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_function_call_graph 1/1 PASS: entry's neighborhood is the single root node with zero edges at depth 2 in both directions.

---
## `get_function_hash`

One function's SHA-256 hash (instruction bytes, address order) (G3)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `function` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_function_hash({
  "function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Single-function hash finding: SHA-256 over the function's instruction bytes in address order, algorithm named (fixture: entry = e9d7d898… over 11 bytes).

Verify:
- Must equal the get_bulk_function_hashes entry and the hash the documentation tools report for the same function.

### Near-miss neighbours — when NOT to use this tool

- **`get_bulk_function_hashes`** — Bulk form returns every function's hash in one run; this is the single-function read — and the verification spot-check for the bulk form.

### Failure modes

- Unknown function (neither a name nor an address in the program) → invalid_request ('no function named or addressed'); no hash is fabricated.
- The digest covers instruction bytes only — data bytes inside the body range are not hashed.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_function_hash 2/2 PASS: entry's e9d7d898… digest with the algorithm named, plus the adversarial refusal — an unknown function is refused invalid_request, never hashed.

---
## `get_function_jump_targets`

Jump instructions in a function and their resolved targets

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `function` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_function_jump_targets({
  "function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Jump census for the resolved function: findings[0] resolves the function; a jumps list with count (fixture: count 0 — entry's push/mov/mov/pop/ret contains no jumps).

Verify:
- Count 0 is a property of THIS function's instructions; verify against disassemble_bytes on the body if a jump-free claim matters.

### Near-miss neighbours — when NOT to use this tool

- **`get_function_call_graph`** — Call graph edges are CALL references; jump targets are control-flow transfers INSIDE/OUT of the function body — different relations.
- **`search_instructions`** — search_instructions finds instructions by mnemonic program-wide; jump targets are per-function and resolved to addresses.

### Failure modes

- Conditional and indirect jumps resolve only as far as Ghidra's analysis resolved them — an empty list for a jump-free straight-line body is exact, not a blind spot claim.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_function_jump_targets 1/1 PASS: entry resolves and its jump census is an empty list with count 0.

---
## `get_function_labels`

Label symbols stored inside a function body

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `function` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_function_labels({
  "function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Stored label symbols inside the function's body: labels list with total (fixture: empty, total 0 — Ghidra's dynamic LAB_ names are not stored symbols).

Verify:
- Distinguish stored labels from display names: cross-check list_names for the program's stored symbol inventory.

### Near-miss neighbours — when NOT to use this tool

- **`list_names`** — list_names is the program-wide symbol inventory; get_function_labels is scoped to one function's body.
- **`get_function_variables`** — Variables are parameters/locals/decompiler symbols; labels are address symbols — different symbol classes.

### Failure modes

- Empty does not mean the disassembly shows no LAB_ names — dynamic names are generated, not stored, and this tool reports stored symbols only.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_function_labels 1/1 PASS: no stored label symbols inside entry's body — labels empty, total 0.

---
## `get_function_pcode`

Raw p-code per instruction, or the decompiler's high p-code (paged)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `function` | string | yes | — |
| `high` | boolean | no | — |
| `limit` | integer | no | — |
| `offset` | integer | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_function_pcode({
  "function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Raw p-code ops for the function (paged; `high` selects the high-p-code form): matched count plus op rows in address order (fixture: 12 ops for 5 instructions, first op the COPY at 00401000 lowering PUSH RBP).

Verify:
- Op count exceeding instruction count is normal (lowering expands); reconcile ops per instruction address against analyze_function's instruction_count.

### Near-miss neighbours — when NOT to use this tool

- **`analyze_function`** — analyze_function summarizes (counts, sizes); get_function_pcode returns the ops themselves.
- **`disassemble_bytes`** — disassemble_bytes decodes raw BYTES linearly; p-code is the lifted IR of an ANALYZED function — different artefact, different preconditions.

### Failure modes

- Raw (low) p-code is the default; do not quote low-p-code varnodes as decompiler variables — that is the high form / get_function_variables' decompiler view.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_function_pcode 1/1 PASS: 12 p-code ops retained for entry's 5 instructions, first op the COPY at 00401000.

---
## `get_function_signature`

One function's signature: prototype string, return type, and parameters (G3)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `function` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_function_signature({
  "function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Signature finding: the prototype string, return_type, parameters, and the prototype's source (fixture: 'undefined processEntry entry(void)', source DEFAULT, return undefined, no parameters).

Verify:
- Source DEFAULT means nobody set a prototype — treat the signature as a placeholder in any reconstruction claim, and check get_function_variables before inferring parameters.

### Near-miss neighbours — when NOT to use this tool

- **`get_function_variables`** — Variables reads the parameter/local LISTS (listing + decompiler views); the signature is the declared prototype string and its source.
- **`analyze_function`** — analyze_function embeds the signature inside a composite summary; this tool is the focused read.

### Failure modes

- A default signature is not evidence the function takes no arguments — it is evidence no prototype was ever applied.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_function_signature 1/1 PASS: entry's signature is the Ghidra default prototype 'undefined processEntry entry(void)' (source DEFAULT), return undefined, parameters empty.

---
## `get_function_variables`

Listing parameters and locals, plus the decompiler's variables

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `function` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_function_variables({
  "function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Three variable views in one envelope: listing parameters, listing locals, and decompiler symbols (fixture: all three empty — void default prototype, straight-line body, nothing derived).

Verify:
- Empty listing parameters under a DEFAULT-source signature (get_function_signature) is expected; a set prototype should be re-read here after any authoring-side prototype change.

### Near-miss neighbours — when NOT to use this tool

- **`get_function_signature`** — The signature declares the prototype; variables enumerates what the listing and decompiler actually hold — they can disagree when a prototype was never applied.
- **`get_function_labels`** — Labels are address symbols in the body, not variables.

### Failure modes

- The three views are distinct sources: decompiler-derived symbols are not listing locals, and neither list being empty proves the other is.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_function_variables 1/1 PASS: listing parameters, listing locals, and decompiler symbols are all empty lists for entry.

---
## `get_function_xrefs`

References into a function's entry and out of its instructions

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `function` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_function_xrefs({
  "function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Function-scoped references: references_to (count + rows with types) and references_from (fixture: to = 2, headed by the EXTERNAL entry-point ref plus the DATA ref from the ELF header; from = 0).

Verify:
- For an entry-point address, references_to must match get_bulk_xrefs for the same address.

### Near-miss neighbours — when NOT to use this tool

- **`get_bulk_xrefs`** — Bulk form is address-scoped and batched; this form resolves a FUNCTION and splits both directions with counts.
- **`get_function_call_graph`** — The call graph carries resolved CALL edges only; xrefs include DATA and EXTERNAL references — a function can have xrefs and no call edges.

### Failure modes

- references_from 0 means the body makes no references — not that the function is unreachable; reachability is references_to / the entry-point census.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_function_xrefs 1/1 PASS: references_to count 2 headed by the EXTERNAL ref, references_from count 0.

---
## `get_full_call_graph`

Every resolved call edge in the program (paged)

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
get_full_call_graph({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Whole-program call graph: edges list, total counting functions examined, status partial with an indirect_calls unknown (fixture: edges empty, total 1).

Verify:
- Always carry the unknowns with the graph: unresolved indirect calls are never in it, so 'no edge' never proves 'no call'.

### Near-miss neighbours — when NOT to use this tool

- **`get_function_call_graph`** — Per-function bounded neighborhood; this is the program-wide graph with its standing partial status.

### Failure modes

- Status is partial BY DESIGN (indirect calls unresolvable statically) — presenting the graph as complete is the misread the unknown exists to prevent.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_full_call_graph 1/1 PASS: edges empty over the 1 function examined, status partial with unknowns[0] naming the indirect_calls blind spot.

---
## `list_functions`

Function inventory with classifications and signatures; offset/limit page the retained rows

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
list_functions({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Function inventory page: total and retained counts, rows with name, entry address, body_size, classification, and signature (fixture: total = retained = 1, entry at 00401000, body_size 11, defined). `more` reports whether the page exhausts the inventory.

Verify:
- Page until more is false / retained equals total before calling the inventory complete.
- Cross-check the sole-function facts against analyze_function on the same target.

### Near-miss neighbours — when NOT to use this tool

- **`get_entry_points`** — Entry points are the externally reachable subset; list_functions is every function, reachable or not.
- **`search_inventory`** — search_inventory matches a substring across functions/symbols/strings; list_functions is the unfiltered inventory census.

### Failure modes

- limit 0 → invalid_request naming the limit floor; the tool never silently clamps the page size.
- A first page with more=true is a partial inventory — never cite its row count as the program's function count.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_functions 2/2 PASS: inventory holds exactly entry (total = retained = 1, body_size 11, defined), plus the adversarial refusal — limit 0 refused invalid_request, never clamped.
