---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-apple
description: >-
  Census Apple-format targets with fathom's apple pack — Mach-O slices and
  load commands with ObjC/Swift inventories, XML and binary plists,
  NSKeyedArchiver object graphs — under fail-closed decoders returning partial
  ok=false findings instead of fabricating structure, and demangle Swift
  symbol lists per symbol (demangled / unchanged / invalid-with-reason).
  Covers 2 fathom tools, a full section each (call shape, worked example,
  verification, near-miss neighbours, failure modes): `census_apple_target`,
  `demangle_swift_symbols`. Use when an Apple artefact (Mach-O binary, plist,
  NSKeyedArchiver archive, NIB, asset catalog) must be censused before deeper
  work, or mangled Swift symbols — from a binary, a crash log, or a census —
  must become readable declarations with per-symbol honesty. Trigger keywords:
  census_apple_target, demangle_swift_symbols, Mach-O census, plist
  projection, NSKeyedArchiver, keyed archive, Swift demangle, $s symbols, _Tt
  symbols, apple_census summary view.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_apple_target
    - demangle_swift_symbols
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Apple census — Apple targets and Swift demangling

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The Apple pack's two read tools share one honesty discipline: never infer structure past a failure. `census_apple_target` identifies the artefact class from the bytes and projects it (a Mach-O's slices and inventories, a plist's typed projection, a keyed archive's resolved object graph); when a decoder fails closed, the census still returns — partial, ok=false, the error named, nothing inferred. `demangle_swift_symbols` applies the same rule per symbol: a name it cannot demangle is classified unchanged or invalid-with-reason, never rewritten into a plausible guess. Both are read-class and need no allow_tools entry.

## The workflow — how the family composes

1. **`census_apple_target` first** on the artefact: read the finding's kind before its facts — mach-o, plist, and keyed-archive projections answer different questions. For a Mach-O, the Swift inventory names the symbols worth demangling in bulk.
2. **Read ok and status before facts**: a partial census with ok=false and a named error ('Mach-O header truncated', 'XML document has no <plist> root') is a complete answer about a broken artefact — stop there; do not route the file to a deeper tool on inferred structure that does not exist.
3. **Use detail='summary' for large censuses**: findings return as kind + facts_digest; cite the digest, and re-run complete only for the findings a decision actually turns on.
4. **`demangle_swift_symbols`** for symbol lists (1–10000 names): feed the census's Swift inventory or any harvested list; read the result per symbol in order — demangled forms are citable, unchanged means 'not a Swift name', invalid carries its probed reason. Check the counts reconcile (demangled + invalid + unchanged = examined).
5. **Boundary refusals are terminal**: missing target (target_unavailable), directory target (unreadable_output), and outside-root target (access_denied) each stop the leg — widen the roots deliberately through the operator if the census is wanted; never copy a file under a root to launder it past the boundary.

Stop condition: a census whose subject sha256 does not match the file the lane believes it censused is not cited — re-run against the right bytes.

## `census_apple_target`

Census an Apple-format target: a Mach-O (fat slices, load-command inventory, code-signature detail, ObjC classes/protocols/methods, Swift 5 types/protocols and demangled Swift symbols), a binary or XML plist, an NSKeyedArchiver archive (object table and projected object graph), a compiled NIB (NIBArchive or keyed-archive encoding), or a compiled asset catalog (.car BOM store: header, key format, facets, appearances, renditions). Mechanism adapted from storytold/craft-anything under the Apache-2.0 election; decoders are fail-closed (ITEM 5)

- Provider: `apple` · class: `read` ·
  profile packs: `apple` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_apple_target({
  "target": "@ref:apple-macho-min/fixture.macho"
})
```

Suite eval call args (apple suite, census_apple_target__macho-min, RUN 2026-12-19, probe-apple): the Mach-O fixture is hand-crafted deterministically (header + LC_UUID + LC_SEGMENT_64), so the Mach-O happy path is fully exercised, not just refusal paths. A second positive eval re-runs the same fixture with detail='summary'. Fixtures by gen_apple.py, twin-generation verified.

### Output and verification

One finding whose kind names the artefact class. Mach-O: kind mach-o, ok=true, per-slice cpu/filetype/UUID (fixture: arm64, filetype 2, uuid 00112233445566778899aabbccddeeff), code_signature.present, dylib list, ObjC and Swift inventories (empty on the minimal fixture), subject sha256/size (128 B on the fixture). XML or binary plist: kind plist, ok=true, the projected key/value pairs with plist types ({Name: FixtureWidget, Count: 7, Enabled: true}; the bplist00 form projects identically, {a: 1}). NSKeyedArchiver: kind keyed-archive, ok=true — archiver, version (100000), object_count (4), per-object class/keys/references, and the projected object graph ($top root -> Planted instance {name: widget}). With detail='summary' the finding carries kind apple_census plus a facts_digest instead of the facts body, and the view block reports detail/findings_returned/findings_total. Read-class; no allow_tools entry needed.

Verify:
- Check subject sha256/size against the file censused — the census is a pure function of those bytes.
- In summary view, cite the facts_digest, never reconstructed facts: the facts body is absent by design.
- On a partial census, read ok=false and the errors map as the result — a fail-closed decode is a finding, not a failed call.

### Near-miss neighbours — when NOT to use this tool

- **`demangle_swift_symbols (this skill)`** — demangles a caller-supplied list of Swift symbol strings; it takes no target and censuses nothing. Symbols found inside a Mach-O are this tool's Swift inventory.
- **`inspect_managed_assembly (managed pack)`** — the .NET PE inventory. A Mach-O or plist is not a managed assembly.

### Failure modes

- Undecodable plist (plain text in a .plist name): NOT a refusal — a partial census, finding kind plist with ok=false, errors naming the failure ('XML document has no <plist> root'), empty findings, and an unknowns entry recording the fail-closed decode. No structure is inferred past the failure.
- Truncated Mach-O (magic present, 14 B): the same fail-closed shape — partial, kind mach-o, ok=false, errors {mach_o: 'Mach-O header truncated'}, no slices or load commands inferred.
- Missing target: target_unavailable naming the unresolvable path — no empty or fabricated census.
- Directory as target: unreadable_output ('Is a directory') — a directory is never walked or censused as a file.
- Target outside every configured root: access_denied with remediation naming target_roots — the file is never read.

### Proof

Proof: fathom eval suite apple.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 14/14 PASS (primo mirror `evals/suites/apple.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-apple.json`). census_apple_target 10/10 PASS: the Mach-O happy path (slice, UUID, empty inventories), the SPEC 6.1 summary view with its facts_digest, both plist encodings projecting identically, the keyed-archive object graph, and the fail-closed partial contracts for garbage plist and truncated Mach-O, plus missing / directory / outside-root refusals..

---
## `demangle_swift_symbols`

Demangle Swift symbols: turn mangled Swift symbol names into readable declarations, in order, each marked demangled, unchanged (not a Swift name) or invalid with its reason. Built-in demangler imported from storytold/craft-anything (Apache-2.0 election); no target needed

- Provider: `apple` · class: `read` ·
  profile packs: `apple` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `symbols` | array | yes | 1-10000 mangled Swift symbol names, one per entry |

Worked example (from the tool's probe/eval fixtures):

```json
demangle_swift_symbols({
  "symbols": [
    "$s4main3fooyyF",
    "$sSS6appendyySSF",
    "$ss5print_9separator10terminatoryypd_S2StF",
    "_TtC4test3Foo"
  ]
})
```

Suite eval call args (apple suite, demangle_swift_symbols__known-manglings, RUN 2026-12-19, probe-apple): four established Swift manglings whose demanglings are also the established outputs of the Swift demangler for these symbols. No target is needed — the input is the symbol list itself.

### Output and verification

A swift_demangle result: per-symbol entries in input order, each echoing the input and marked demangled (with the canonical readable form — '$s4main3fooyyF' -> 'main.foo() -> ()', '$ss5print_9separator10terminatoryypd_S2StF' -> 'Swift.print(_: Any..., separator: Swift.String, terminator: Swift.String) -> ()', legacy '_TtC4test3Foo' -> 'test.Foo'), unchanged (not a Swift name — plain identifiers, the empty string, prose), or invalid with its specific reason ('$s' -> '0 nodes left after decoding', '$sZZZ' -> 'operator without operand', truncated '$s4main3foo' -> '2 nodes left after decoding', '$sSi1gSi_tcfC' -> 'expected parameter types'). Facts counts (demangled/invalid/unchanged) and coverage (examined=total, exhaustive). A malformed symbol is a per-symbol classification, never a call failure, and no demangled value is ever fabricated (invalid/unchanged entries carry null). Read-class.

Verify:
- Check the counts against the per-symbol entries (demangled + invalid + unchanged = examined = total).
- An invalid entry's reason string is the finding — quote it rather than paraphrasing the symbol as 'broken Swift'.
- Unchanged means 'not a Swift name', not 'demangling failed' — never rewrite an unchanged symbol.

### Near-miss neighbours — when NOT to use this tool

- **`census_apple_target (this skill)`** — censuses a target file, including the Swift types inside a Mach-O. A bare list of symbol strings with no file is this tool.

### Failure modes

- Empty symbols array: invalid_request 'symbols must hold 1-10000 names' (category invalid_input) — an out-of-contract request never returns an empty success.
- Observed, not graded (suite digest note): the tool ignores undeclared extra arguments despite additionalProperties:false in its schema (probe-apple demangle_extra succeeded). Do not rely on extra-argument rejection.

### Proof

Proof: fathom eval suite apple.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 14/14 PASS (primo mirror `evals/suites/apple.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-apple.json`). demangle_swift_symbols 3/3 PASS: the four known manglings demangle to their canonical forms, a mixed batch of 8 classifies per symbol in order (0 demangled / 4 invalid with probed reasons / 4 unchanged, no fabricated values), and the empty-array contract refuses by name..

## Guardrails

- Preconditions: the Apple artefact (Mach-O, plist, NSKeyedArchiver archive, NIB, asset catalog) or the Swift symbol list is in hand as a file or list.
- Forbidden: fabricating structure a fail-closed decoder did not return — partial ok=false findings are the result; copying an outside-root file under a root to launder it past the boundary.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the Apple census (slices, load commands, ObjC/Swift inventories, plist/archiver projections) and per-symbol demangle results (demangled / unchanged / invalid-with-reason).
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: census and demangle results are deterministic over the same artefact; boundary targets refuse by name (target_unavailable, unreadable_output, access_denied).
- Failure output: the tool's refusal verbatim, naming the target it failed on
