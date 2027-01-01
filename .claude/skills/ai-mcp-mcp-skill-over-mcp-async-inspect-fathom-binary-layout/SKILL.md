---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-binary-layout
description: >-
  Inspect native binaries with fathom's layout family: the PE exception-directory census with its divergence verdict, the PE resource census, direct container layout inspection, function matching across two builds, and the no-target number converter. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_pe_exception_directory`, `convert_number`, `inspect_binary_layout`, `inspect_pe_resources`, `match_functions_across_builds`. Use when a PE file's exception directory or resources must be censused, a binary's layout and mitigation candidates read, two builds' functions lined up, or an integer converted across bases and widths. Trigger keywords: census_pe_exception_directory, convert_number, inspect_binary_layout, inspect_pe_resources, match_functions_across_builds, PE resources, RUNTIME_FUNCTION, .pdata, cross-build matching.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_pe_exception_directory
    - convert_number
    - inspect_binary_layout
    - inspect_pe_resources
    - match_functions_across_builds
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom binary layout — PE directories and resources, binary layout, cross-build function matching, number conversion

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Native-binary inspection read directly from the artefacts — no engine, no Ghidra run. The two PE censuses split the file by directory (exception table vs resources) and both refuse on the missing MZ signature; the exception census's divergence verdict (agree / relocated / invalid) is a protection-marker signal to report, not a defect to repair. inspect_binary_layout is the generic container read whose partial status is an honest shape, match_functions_across_builds lines two builds up in staged passes and reports ambiguity instead of guessing, and convert_number is the family's utility: one integer, all its views, no target at all.

## The workflow — how the family composes

1. **PE files split by question**: exception directory / RUNTIME_FUNCTION validity / divergence verdict → `census_pe_exception_directory` (report the verdict WITH its violation counts; 'relocated' is the protection-marker signal); resources (.rsrc leaves, dialogs, icons, manifest, header facts) → `inspect_pe_resources`. Both refuse non-PE targets on the MZ signature — that refusal is the contract, proven in the suite.
2. **`inspect_binary_layout`** for a non-PE or generic container read: layout + mitigation candidates, read directly. Carry its partial status and named gaps; candidates are not a hardening verdict.
3. **`match_functions_across_builds`** for two builds (source = older, target = newer): staged passes (exact name → Rust name sans compiler hash → identical body → address-masked body → structural similarity); pairs flag renames with body comparisons, one-build-only functions list as removed/added, and ambiguous candidates are REPORTED — never guessed to complete the table.
4. **`convert_number`** whenever a bare integer needs its views: hex/dec/oct/bin/bytes at an explicit width (the suite's primary is 0x2A at 32 bits; the u64-max leg carries the boundary). It takes no target — do not point it at a file.

Cross-reference: Ghidra-class deep analysis is the ghidra pack, not this family; this family's matching is the direct goblin read the schema contracts.

## `census_pe_exception_directory`

PE exception-directory census: the section table (names, sizes, entropy class), all sixteen data directories, a validity parse of the RUNTIME_FUNCTION table at the exception directory's declared location and at the .pdata section's raw bytes, and the divergence verdict — agree, relocated (the genuine table lives under another section name: the protection-marker signal), or invalid — with the violation counts behind it

- Provider: `pe` · class: `read` ·
  profile packs: `games` (and `full`)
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
census_pe_exception_directory({
  "target": "<one PE (.exe/.dll) file under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no PE fixture exists (the estate's .exe fixtures are text stand-ins); the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'missing MZ signature; not a PE file'.

### Output and verification

PE exception-directory census: the section table (names, sizes, entropy class), all sixteen data directories, a validity parse of the RUNTIME_FUNCTION table at the exception directory's declared location and at the .pdata section's raw bytes, and the divergence verdict — agree, relocated (the genuine table under another section name: the protection-marker signal), or invalid — with the violation counts behind it.

Verify:
- Report the divergence verdict with its violation counts — the verdict without the counts is an unsupported claim.
- Compare both parse sites (declared location vs .pdata raw bytes) before citing either table as genuine.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_pe_resources`** — the .rsrc resource census of the same PE family. The exception directory and its divergence verdict are this tool.
- **`inspect_binary_layout`** — container layout and mitigation candidates read directly. The PE exception-table validity parse is this tool.

### Failure modes

- A non-PE target refuses on the missing MZ signature — no section or directory facts are fabricated from foreign bytes.
- A 'relocated' verdict is a protection-marker signal to report, not an error to repair: the tool censuses, it does not fix the directory.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_pe_exception_directory 4/4 PASS: the contract MZ-signature refusal (unsupported_target), plus the missing-target and malformed-args legs. Contract-only coverage: no PE fixture exists; only the MZ-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `convert_number`

Hex/decimal/octal/binary/byte views of one integer at a width (no target)

- Provider: `local` · class: `read` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `bits` | integer (enum: 8, 16, 32, 64) | no | — |
| `value` | ['string', 'integer'] | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
convert_number({
  "bits": 32,
  "value": "0x2A"
})
```

Eval evals (games-remainder, RUN 2026-12-19): the primary leg converts 0x2A at 32 bits exactly (findings kind number, coverage examined 1 / exhaustive true / total 1), and the u64-max leg carries the width boundary. Example args are the suite's own primary call args, verbatim.

### Output and verification

Hex/decimal/octal/binary/byte views of one integer at a width. No target: the value argument is the whole input.

Verify:
- Cross-check the views against each other (hex/dec/oct/bin/bytes must agree at the stated width).
- Cite the width with any converted value — 0x2A at 8 bits and at 64 bits are different byte views.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_binary_layout`** — lays out a binary container's structure. A bare integer's representation views are this tool — it takes no target at all.
- **`inspect_pe_resources`** — PE header facts include numbers in context. Converting one integer across bases/widths is this tool.

### Failure modes

- An unparseable value is refused by name — the tool never coerces a near-miss string into a number.
- Width is explicit: a value exceeding the named bits is a contract question, not a silent truncation — check the bits you asked for against the views returned.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). convert_number 5/5 PASS: 5/5: the primary conversion exact, the u64-max boundary, the bad-value and malformed legs, and the honest wrong-format leg.

---
## `inspect_binary_layout`

Container layout and mitigation candidates, read directly (no engine)

- Provider: `native-layout` · class: `read` ·
  profile packs: `games` (and `full`)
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
inspect_binary_layout({
  "target": "<one binary file under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the unity-nonbundle stand-in target inspects with status partial and findings kind layout, coverage examined 1 / exhaustive false / total 1 — the honest partial for bytes whose container the reader can only partly establish.

### Output and verification

Container layout and mitigation candidates of one binary, read directly (no engine): the layout facts the bytes support, with the aspects that cannot be established named in the partial result.

Verify:
- Carry the partial status and its named gaps into the record — they bound the layout claims.
- Mitigation entries are candidates from the layout, not a hardening verdict on the program.

### Near-miss neighbours — when NOT to use this tool

- **`match_functions_across_builds`** — lines two builds' functions up. One binary's layout is this tool.
- **`inspect_artifact`** — file identity and classification. Layout and mitigation candidates are this tool.

### Failure modes

- Status partial is the honest shape for a partly-establishable container: the unestablished aspects are named, never filled in from the file's name or extension.
- A missing target is target_unavailable and empty args invalid_request; no layout is fabricated for either.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_binary_layout 4/4 PASS: the layout inspection on the fixture (status partial, layout finding), the honest wrong-format answer, and the missing/malformed legs.

---
## `inspect_pe_resources`

PE resource census: the .rsrc directory walked to its leaves — RT_DIALOG templates decoded (classic and DLGTEMPLATEEX), RT_GROUP_ICON reassembled into .ico form and hashed, RT_BITMAP reassembled into .bmp form, RT_MANIFEST inlined, RCDATA fingerprinted; header facts carry architecture, subsystem, DLL characteristics, sections, and .NET presence

- Provider: `pe` · class: `read` ·
  profile packs: `games` (and `full`)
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
inspect_pe_resources({
  "target": "<one PE (.exe/.dll) file under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no PE fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'missing MZ signature; not a PE file'.

### Output and verification

PE resource census: the .rsrc directory walked to its leaves — RT_DIALOG templates decoded (classic and DLGTEMPLATEEX), RT_GROUP_ICON reassembled into .ico form and hashed, RT_BITMAP reassembled into .bmp form, RT_MANIFEST inlined, RCDATA fingerprinted; header facts carry architecture, subsystem, DLL characteristics, sections, and .NET presence.

Verify:
- Cite header facts (architecture, subsystem, .NET presence) from the header finding, not from the filename or extension.
- Icon/bitmap hashes are over the reassembled forms — say so when citing them.

### Near-miss neighbours — when NOT to use this tool

- **`census_pe_exception_directory`** — the exception directory and RUNTIME_FUNCTION divergence verdict. Resources are this tool.
- **`inspect_binary_layout`** — generic container layout. The PE .rsrc walk is this tool.

### Failure modes

- A non-PE target refuses on the missing MZ signature — resource facts are never assembled from a file that is not a PE.
- Reassembled icon/bitmap forms are census artefacts (hashed/inlined in the result), not extracted files — nothing is written to disk.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_pe_resources 4/4 PASS: the contract MZ-signature refusal (unsupported_target), plus the missing-target and malformed-args legs. Contract-only coverage: no PE fixture exists; only the MZ-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `match_functions_across_builds`

Line the functions of two builds of a program up (source = older build, target = newer build): staged matching by exact name, Rust name without its compiler hash, identical body bytes, address-masked body bytes, then structural similarity. Pairs flag renames and carry the body comparison; ambiguous candidates are reported, never guessed; functions only one build has are listed as removed (source) and added (target). Read directly from the artifacts with goblin — no Ghidra run needed

- Provider: `native-layout` · class: `read` ·
  profile packs: `games` (and `full`)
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
match_functions_across_builds({
  "source": "<older build binary under a target root>",
  "target": "<newer build binary under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no ELF/Mach-O/PE fixture pair exists (the pair fixtures are text stand-ins — the graded pair is pair-identical/a.bin vs b.bin); the contract is the probed refusal naming the binary kinds the matcher requires. Example args are the suite's pair, as placeholders.

### Output and verification

Function matching between two builds (source = older, target = newer), read directly with goblin — no Ghidra run: staged matching by exact name, Rust name without its compiler hash, identical body bytes, address-masked body bytes, then structural similarity. Pairs flag renames and carry the body comparison; ambiguous candidates are reported, never guessed; functions only one build has are listed as removed (source) and added (target).

Verify:
- Read renames with their body comparisons: a name change with identical bytes and a body change under one name are different findings.
- Reconcile added + removed + paired against both builds' function totals before citing coverage.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_binary_layout`** — one binary's layout. Two builds lined up function-by-function is this tool.
- **`inspect_artifact`** — identity of one file. Cross-build function correspondence is this tool.

### Failure modes

- Ambiguous candidates are reported as ambiguous — the matcher never guesses a pairing to complete the table.
- Non-binary inputs refuse naming the required kinds; a text pair is never force-matched by content similarity.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). match_functions_across_builds 4/4 PASS: the contract refusal naming the required binary kinds on the text stand-in pair, plus the missing-target and malformed-args legs. Contract-only coverage: no binary fixture pair exists; only the refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

## Guardrails

- Preconditions: the binary target is the file the task names, read as data — corpus binaries are inventoried and inspected, never executed outside the isolated seat.
- Forbidden: reporting the PE exception-directory census without its divergence verdict; presenting mitigation candidates from inspect_binary_layout as confirmed mitigations; lining up functions across two builds without the match evidence the tool returns.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the layout readings — the PE exception-directory census with its divergence verdict, the PE resource census, the container layout inspection, cross-build function matches, and number conversions.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: counts and addresses reconcile against the binary's own directory structures as the tools report them; a cross-build match is carried only with its match evidence.
- Failure output: the tool's refusal verbatim, naming the target it failed on
