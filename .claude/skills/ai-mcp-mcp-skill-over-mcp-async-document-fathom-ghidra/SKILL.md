---
name: ai-mcp-mcp-skill-over-mcp-async-document-fathom-ghidra
description: >-
  Transfer function documentation between Ghidra programs through fathom: read one function's documentation set, compare two programs' documentation with the hash-match plan and completeness measures, then apply per function or merge in bulk — in that order. Covers 4 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `apply_function_documentation`, `compare_programs_documentation`, `get_function_documentation`, `merge_program_documentation`. Use when documentation from an analysed Ghidra program must be carried to another program, two programs' documentation completeness must be compared, or one function's full documentation set must be read before a transfer. Trigger keywords: get_function_documentation, compare_programs_documentation, apply_function_documentation, merge_program_documentation, ghidra documentation transfer, hash-match plan.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - apply_function_documentation
    - compare_programs_documentation
    - get_function_documentation
    - merge_program_documentation
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom ghidra documentation transfer — compare, apply, merge

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

This family moves the analyst's documentation — names, signatures, comments, bookmarks, tags — from a documented program to an undocumented one, matching functions by their instruction-byte hash (entry's is e9d7d898… in the proven evals, the same digest the hash and bulk-hash tools report). It is the only family here whose natural unit is a PAIR of programs, and its four tools form a strict order: get the set, compare the pair, then write — per function with apply, or in bulk with merge. The same-subject cases are the family's control experiments and both are recorded no-ops: applying a program onto itself applies 0 with noop true, and merging a program into itself matches the plan and transfers nothing. A noop is therefore a meaningful outcome — it proves the plan ran and found nothing to move — and never a failure to be retried into a write.

## The workflow — how the family composes

**Verify before you write.** Every mutation in this family is execute-class and default-deny (an `allow_tools` grant is required; without one the refusal is `access_denied`, which is a policy answer, not an argument error). Before any write, read the current state with the read-side siblings (the ghidra read family's signature / variables / documentation censuses, or this family's own read tools where it has them) so the write is aimed at a state you have actually seen. After the write, read back: a mutation is proven by its postconditions string AND by the read-back, never by the call's success alone.
**Transaction discipline.** All of these writes run through the transactional G2 path: applied 1, transaction committed, a postconditions finding verifying the recorded effect, and project_hash_before/after (volatile digests — shape only). Any failed precondition rolls the whole transaction back; a rolled-back call leaves the program exactly as it was and must be re-decided from the failure, not retried blind. Batch forms are ONE transaction: read the envelope's applied count as the outcome — a submitted list is not a result, and a partial reading (some entries applied, some refused) is reported as exactly that, never rounded up to success.
3. **Documentation merge order — the family's spine.** (1) `get_function_documentation` on the source function: read the actual set (name, signature, parameters, comments, bookmarks, tags) — empty fields are recorded as empty lists, and documented true means the set is fully recorded, not that it is rich. (2) `compare_programs_documentation` on the pair: the hash-match plan (which functions match, by instruction-byte hash) and BOTH sides' completeness percentages price the transfer before any write exists. (3) `apply_function_documentation` per function where control matters (a named source function, an optional target_function when the receiver differs). (4) `merge_program_documentation` for the bulk remainder the plan already priced.
4. **Never merge blind.** A merge without the compare discards the plan and both completeness measures — the two numbers that say what the merge can and cannot do. Functions whose hashes do not match are not in the plan and are not transferred by insistence; a hash mismatch is a finding about the pair, routed back to analysis, not overridden.
5. **Read noop correctly.** Same-subject apply and merge are recorded no-ops (applied 0, noop true) BY CONTRACT — the transfer does not rewrite a program against itself. In a real pair, applied 0 with noop true likewise means the plan found nothing new; report it as the outcome, do not re-run hoping for a write.
6. **Verify after transfer.** Re-run compare: the target's completeness should move by exactly what the plan promised, and get_function_documentation on a transferred function should show the source's set. A completeness move that disagrees with the plan is a discrepancy to reconcile, not a success to round up.

## `apply_function_documentation`

Transfer one documented function's documentation set onto its hash-matched counterpart in the target (Execute; G2 transactional path, G3)

- Provider: `ghidra` · class: `execute` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `function` | string | yes | — |
| `source` | string | yes | Documented binary: path under a configured target root |
| `target` | string | yes | Path under a configured target root |
| `target_function` | string | no | — |

Worked example (from the tool's probe/eval fixtures):

```json
apply_function_documentation({
  "function": "entry",
  "source": "@ref:proof-subject-binary/subject.elf",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args (fathom eval suite ghidra.json, RUN 2026-12-19; the @ref target is the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64, entry at 00401000). Applying documentation from a binary onto ITSELF is a recorded no-op: applied 0, noop true, reason naming the same-subject case — the transfer does not rewrite the program against itself. Optional `target_function` in the schema names a different receiving function.

### Output and verification

The transactional G2 mutation envelope: `applied`, the transaction state (committed), a postconditions finding verifying the recorded effect, and project_hash_before/after (volatile project digests — FORMAT D2 shape-safe; compare shape, never values). On success the postconditions verify 'applied 0, noop true (same subject)'.

Verify:
- Read the envelope, not the call: applied must be 1, the transaction committed, and the postconditions string must read 'applied 0, noop true (same subject)' — anything else is a rollback, whatever the prose says.
- Re-read with the cluster's read-side sibling after the write (signature/variables census for functions, layout/enum census for types, get_comment/list_bookmarks for annotations, get_function_tags/list_function_tags for tags, get_xrefs_* for references): the write is proven by the read-back, not by the envelope alone.

### Near-miss neighbours — when NOT to use this tool

- **`merge_program_documentation`** — the whole-program bulk transfer; apply is the per-function, controlled form — compare first, apply where control matters, merge the remainder.
- **`get_function_documentation`** — the read side: what a function's documentation set IS, on either program, before any transfer.
- **`compare_programs_documentation`** — the read-only dry run over both programs: hash-match plan + completeness on both sides, before any write.

### Failure modes

- Execute-class and default-deny: with no `allow_tools` grant the call is refused `access_denied` naming the default-deny rule and nothing mutates — proven verbatim for rename_function in this suite; the class rule is uniform across the ghidra mutation tools. Do not read the denial as an argument error.
- Any failed precondition rolls the whole transaction back: the envelope reports the failure and the program is left as it was — a partial write is never the outcome, and a rolled-back call must be re-decided, not retried blind.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). apply_function_documentation 1/1 PASS: the same-subject application is a recorded noop (applied 0, noop true, reason naming the same-subject case).

---
## `compare_programs_documentation`

Compare two binaries' documentation: hash-match plan plus measured completeness for both sides (G3)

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
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
compare_programs_documentation({
  "source": "@ref:proof-subject-binary/subject.elf",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args (fathom eval suite ghidra.json, RUN 2026-12-19; the @ref target is the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64, entry at 00401000). Comparing the fixture against itself: the hash-match plan matches the single function (entry, e9d7d898…) and both sides measure 100.0% documented. This is the read-side dry run to run BEFORE any apply/merge: it prices the transfer before a write exists.

### Output and verification

A read envelope: the finding(s) for the queried subject plus coverage/matched accounting. On the suite fixture: identical_subjects true, matched_count 1, both sides 100.0% documented (1 of 1).

Verify:
- Check the result against the fixture-scale fact the suite proved: identical_subjects true, matched_count 1, both sides 100.0% documented (1 of 1).
- Carry empty results as recorded states (empty list / matched 0 / total 0), never as errors and never as missing fields.

### Near-miss neighbours — when NOT to use this tool

- **`merge_program_documentation`** — executes the transfer this read prices; running merge without compare discards the plan and both completeness measures.
- **`get_function_documentation`** — one function's set on one program; compare is program-vs-program with the hash-match plan.

### Failure modes

- A target that does not exist under the configured roots is a whole-call refusal coded `target_unavailable` — no result is fabricated for a program that could not be read (the pack-wide contract, proven on the read side of this suite).

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). compare_programs_documentation 1/1 PASS: the self-comparison reports identical_subjects true, matched_count 1, and 100.0% documented on both sides.

---
## `get_function_documentation`

One function's full documentation set: name, prototype, comments, bookmarks, tags, variables (G3)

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
get_function_documentation({
  "function": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args (fathom eval suite ghidra.json, RUN 2026-12-19; the @ref target is the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64, entry at 00401000). Entry's documentation set on a fresh import: name entry (IMPORTED source), default signature 'undefined processEntry entry(void)', return type undefined, and EMPTY (recorded, not missing) parameters, comments, bookmarks and tags — yet documented is true because the set is fully recorded. The paired function record carries the e9d7d898… hash.

### Output and verification

A read envelope: the finding(s) for the queried subject plus coverage/matched accounting. On the suite fixture: entry documented true; default signature, no parameters/comments/bookmarks/tags.

Verify:
- Check the result against the fixture-scale fact the suite proved: entry documented true; default signature, no parameters/comments/bookmarks/tags.
- Carry empty results as recorded states (empty list / matched 0 / total 0), never as errors and never as missing fields.

### Near-miss neighbours — when NOT to use this tool

- **`compare_programs_documentation`** — program-level comparison with completeness percentages; this tool is the single-function set, fields recorded individually (empty lists are recorded, not missing).
- **`apply_function_documentation`** — the write that consumes a documentation set; read the source's set with this tool before applying it anywhere.

### Failure modes

- A target that does not exist under the configured roots is a whole-call refusal coded `target_unavailable` — no result is fabricated for a program that could not be read (the pack-wide contract, proven on the read side of this suite).

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_function_documentation 1/1 PASS: entry's fresh documentation set is fully recorded — documented true with empty fields recorded as empty lists, paired hash e9d7d898….

---
## `merge_program_documentation`

Transfer documentation from a documented binary onto every hash-matched function of the target in one transaction; unmatched and ambiguous functions are reported, never guessed (Execute; G3)

- Provider: `ghidra` · class: `execute` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `source` | string | yes | Documented binary: path under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
merge_program_documentation({
  "source": "@ref:proof-subject-binary/subject.elf",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args (fathom eval suite ghidra.json, RUN 2026-12-19; the @ref target is the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64, entry at 00401000). Merging the fixture onto itself: the hash-match plan matches the single function but there is nothing new to transfer, so the merge is a recorded no-op. Merge order matters: compare first, apply per-function where control is needed, merge for the bulk remainder — and a noop on identical subjects is the control case that proves the plan ran.

### Output and verification

The transactional G2 mutation envelope: `applied`, the transaction state (committed), a postconditions finding verifying the recorded effect, and project_hash_before/after (volatile project digests — FORMAT D2 shape-safe; compare shape, never values). On success the postconditions verify 'applied 0, noop true (hash-match plan matched 1 function, nothing new)'.

Verify:
- Read the envelope, not the call: applied must be 1, the transaction committed, and the postconditions string must read 'applied 0, noop true (hash-match plan matched 1 function, nothing new)' — anything else is a rollback, whatever the prose says.
- Re-read with the cluster's read-side sibling after the write (signature/variables census for functions, layout/enum census for types, get_comment/list_bookmarks for annotations, get_function_tags/list_function_tags for tags, get_xrefs_* for references): the write is proven by the read-back, not by the envelope alone.

### Near-miss neighbours — when NOT to use this tool

- **`apply_function_documentation`** — the per-function form for controlled transfers; merge is the bulk remainder after compare has priced it.
- **`compare_programs_documentation`** — the read-only plan (hash-match + completeness) that must precede the merge; identical subjects merge to a recorded noop — that control case proves the plan ran.

### Failure modes

- Execute-class and default-deny: with no `allow_tools` grant the call is refused `access_denied` naming the default-deny rule and nothing mutates — proven verbatim for rename_function in this suite; the class rule is uniform across the ghidra mutation tools. Do not read the denial as an argument error.
- Any failed precondition rolls the whole transaction back: the envelope reports the failure and the program is left as it was — a partial write is never the outcome, and a rolled-back call must be re-decided, not retried blind.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). merge_program_documentation 1/1 PASS: the same-subject merge is a recorded noop (applied 0, noop true) with the hash-match plan matching the single function.

## Guardrails

- Preconditions: both programs of the pair are under configured target roots, the current state has been read with the read-side siblings before any write, and an `allow_tools` grant covers the execute-class writes (without one the refusal is `access_denied` — a policy answer, not an argument error).
- Forbidden: merging without the compare — a merge without compare_programs_documentation discards the plan and both completeness measures; transferring a function whose instruction-byte hash does not match (a hash mismatch is a finding routed back to analysis, never overridden); re-running a recorded no-op (applied 0, noop true) hoping for a write; rounding a partial apply up to success.
- Stop conditions: any precondition fails and the transaction rolls back — the program is left exactly as it was; re-decide from the failure, never retry blind; or the post-transfer completeness move disagrees with the plan — stop and reconcile the discrepancy.
- Owner-escalation acts: widening an `allow_tools` grant or writing outside the named pair stays an Owner / programme act.

## Outputs

- Artefacts: the documentation transfer: per-function applies and the bulk merge, each with its applied count, transaction outcome, postconditions string, and the before/after completeness percentages.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: every mutation is proven by its postconditions string AND by read-back (get_function_documentation on a transferred function shows the source's set; compare re-run shows completeness moved by exactly what the plan promised).
- Failure output: the tool's refusal verbatim, naming the target it failed on
