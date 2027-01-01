# Fathom Ghidra search — patterns, strings, detectors, properties — full tool sections

> The full per-tool sections for `ai-mcp-mcp-skill-over-mcp-async-search-fathom-ghidra`, generated with
> the skill body from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. The
> SKILL.md body carries the routing, the workflow, and a one-line
> summary per tool; the sections below are the contract detail.
> Where this file and the live server disagree, the live server
> wins — re-derive with `session_info` and a fresh tools/list.

## `detect_crypto_constants`

Known cryptographic constant tables in initialized memory (algorithm inferred)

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
detect_crypto_constants({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Detector envelope: findings (constant-table identifications with locations) plus coverage accounting — fixture: zero findings with full coverage (examined = total = 13 bytes of initialized memory scanned).

Verify:
- An empty result is only as strong as its coverage line: examined must equal total before 'no crypto constants' is claimed.

### Near-miss neighbours — when NOT to use this tool

- **`search_byte_patterns`** — Pattern search finds byte sequences YOU specify; the detector matches KNOWN cryptographic constant tables on its own roster.
- **`detect_malware_behaviors`** — Behavior detection reads imports/strings for capability indicators; crypto detection reads memory bytes for constant tables — different evidence, different tools.

### Failure modes

- Zero findings with partial coverage would not be an all-clear; on the fixture coverage is full, and the empty result is exact for the scanned bytes.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). detect_crypto_constants 1/1 PASS: zero findings with full coverage — examined equals total (13) over the fixture's initialized memory.

---
## `detect_malware_behaviors`

Capability indicators from imports and strings (inferred; not a verdict)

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
detect_malware_behaviors({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Behavior-verdict envelope: findings (capability indicators matched on imports/strings), status partial, and unknowns naming the blind spots — fixture: findings empty, unknowns[0] names static_code (statically linked / dynamically resolved APIs are not matched by import name).

Verify:
- Always report the unknowns with the verdict: absence of findings is NOT a cleanliness verdict, and the tool says so itself.

### Near-miss neighbours — when NOT to use this tool

- **`find_anti_analysis_techniques`** — Anti-analysis detection is the evasion subset (anti-debug/anti-VM/timing) over instructions+imports+strings; behavior detection is the broader capability census over imports/strings.
- **`extract_iocs_with_context`** — IOC extraction pulls concrete indicators (from strings) with context; behavior detection classifies capabilities — indicators vs verdicts.

### Failure modes

- The standing misuse: quoting 'no malware behaviors found' as 'the binary is clean'. The partial status + static_code unknown forbid that sentence.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). detect_malware_behaviors 1/1 PASS: findings empty with status partial and unknowns[0] naming the static_code blind spot instead of claiming a clean bill.

---
## `disassemble_bytes`

Read-only linear disassembly of up to 4,096 bytes from an address

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `address` | string | yes | — |
| `length` | integer | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
disassemble_bytes({
  "address": "00401000",
  "length": 11,
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Linear disassembly of raw bytes at an address: instruction rows (address, text), consumed byte count, listing_agreement against the program listing, and the stop reason — fixture: exactly 5 instructions (PUSH RBP; MOV RBP,RSP; MOV EAX,0x2a; POP RBP; RET), consumed 11, agreement 5, stop length_reached.

Verify:
- listing_agreement below the decoded count flags divergence between raw decode and the analyzed listing — investigate, do not average.
- Cross-check the decoded rows against analyze_function's instruction_count for the containing function.

### Near-miss neighbours — when NOT to use this tool

- **`get_function_pcode`** — P-code is lifted IR of an analyzed function; disassemble_bytes is a raw linear decode of bytes you address — usable where no function exists.
- **`search_instructions`** — Search finds instructions matching a query in the listing; disassembly decodes a byte range whether or not a function covers it.

### Failure modes

- length is bounded 1..=4096: 8192 → invalid_request naming the bound; the tool never silently truncates to the cap.
- Linear decode from a mid-instruction address desynchronizes — the address is the caller's responsibility.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). disassemble_bytes 2/2 PASS: the 11-byte entry body decodes to exactly the 5 recorded instructions with consumed 11 and listing_agreement 5, plus the adversarial refusal — length 8192 refused invalid_request naming the 1..=4096 bound, never truncated.

---
## `extract_iocs_with_context`

URLs, IPs, domains, emails, registry keys, and paths in strings, with referencing functions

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
extract_iocs_with_context({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

IOC census: findings (indicators with surrounding context) plus coverage over examined strings — fixture: zero findings over zero examined strings (the fixture defines no strings at all).

Verify:
- Coverage is the denominator: 0 examined strings makes the empty result a statement about the fixture, not about IOC absence in general.

### Near-miss neighbours — when NOT to use this tool

- **`list_strings`** — list_strings is the string census itself; the IOC extractor pattern-matches those strings for indicators and attaches context.
- **`detect_malware_behaviors`** — Behavior verdicts classify capabilities; IOCs are the concrete indicator artefacts — extract IOCs when the deliverable is a list, behaviors when it is a verdict.

### Failure modes

- Zero findings over zero strings is an empty census, not a failure and not an all-clear for string-bearing binaries.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). extract_iocs_with_context 1/1 PASS: zero findings over zero examined strings — an empty census, completed successfully.

---
## `find_anti_analysis_techniques`

Anti-debug, anti-VM, and timing indicators from imports, instructions, strings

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
find_anti_analysis_techniques({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Anti-analysis census: findings over instructions/imports/strings, status partial, unknowns naming scope limits — fixture: findings empty over 5 examined instructions, unknowns[0] names instruction_set (the instruction rules are x86 mnemonics).

Verify:
- Carry the partial status and the instruction_set unknown into any report — on a non-x86 target the instruction leg does not apply.

### Near-miss neighbours — when NOT to use this tool

- **`detect_malware_behaviors`** — Behavior detection is the broad capability census; this tool is the evasion-technique subset with instruction-level rules.
- **`search_instructions`** — Mnemonic search finds what YOU name; anti-analysis detection applies its own indicator roster.

### Failure modes

- Empty findings is not an all-clear: the verdict is partial by design and says which leg is scoped out.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). find_anti_analysis_techniques 1/1 PASS: findings empty over 5 examined instructions, status partial with unknowns[0] naming the instruction_set scope limit rather than a false all-clear.

---
## `get_property`

Value of one user property map at one address

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `address` | string | yes | — |
| `map` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_property({
  "address": "00401000",
  "map": "Bookmarks",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Single user-property read at an address within a named property map — or an honest partial: absent map → status partial, findings empty, unknowns[0] naming the missing map ('Bookmarks' on the fixture). No value is fabricated and the read does not hard-fail.

Verify:
- Check list_property_maps first: a named map that the census does not show will answer partial-with-unknown, by contract.

### Near-miss neighbours — when NOT to use this tool

- **`list_properties`** — Property census (entries, optionally per map); get_property is the single address+map read.
- **`get_program_options`** — Program options are Ghidra's recorded settings; user properties are a separate per-address store — different tools, different stores.

### Failure modes

- A partial with a property_map unknown is the absence contract — never report it as 'property value: none/empty', which invents a stored value.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_property 1/1 PASS: for the absent 'Bookmarks' map the tool answers partial with a property_map unknown naming the map — no fabricated value, no hard failure.

---
## `list_properties`

User property map entries, optionally one map (paged)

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
| `map` | string | no | — |
| `offset` | integer | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
list_properties({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

User-property census: properties list with total (optionally scoped by map) — fixture: empty, total 0 (the program carries no user property entries).

Verify:
- Reconcile with list_property_maps: entries presuppose maps; both empty on the fixture is coherent.

### Near-miss neighbours — when NOT to use this tool

- **`list_property_maps`** — Maps are the containers; properties are the entries inside them — census maps to know where entries could live.
- **`get_property`** — Single-entry read at an address; the census is the inventory form.

### Failure modes

- total 0 is the fresh-program state, not a read failure.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_properties 1/1 PASS: the property census is empty with total 0.

---
## `list_property_maps`

User property maps with value classes and sizes (paged)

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
list_property_maps({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Property-map census: property_maps list with total — fixture: empty, total 0 (the same absence get_property reports per named map).

Verify:
- Use as the pre-check before get_property: no maps → every named-map read answers partial-with-unknown.

### Near-miss neighbours — when NOT to use this tool

- **`list_properties`** — Entries across (or within) maps; maps are the container census.
- **`list_data_type_categories`** — Categories organize data TYPES; property maps organize per-address user properties — unrelated stores.

### Failure modes

- Do not confuse user property maps with Ghidra bookmarks or program options — three different stores, three different tool families.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_property_maps 1/1 PASS: no user property maps defined — property_maps empty with total 0.

---
## `list_scripts`

Scripts in fathom's provider script dir, with digests

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

No arguments. Call with an empty object `{}`.

Worked example (from the tool's probe/eval fixtures):

```json
list_scripts({})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Provider script roster: the Ghidra scripts in fathom's provider script dir, each with size and SHA-256 digest and a run_by_fathom flag — fixture of record: 5 scripts; FathomExportAnalysis.java (96,993 bytes, digest bb6b21b6…) is the one fathom itself runs; the il2cpp and mutation scripts are run_by_fathom false. The dir path is the build tree's and is normalized.

Verify:
- run_by_fathom is the trust line: only the flagged script is part of fathom's own execution path; the others are present, not invoked.
- Cite digests, not the normalized dir path, when referring to a script's identity.

### Near-miss neighbours — when NOT to use this tool

- **`list_analyzers`** — Analyzers are Ghidra's built-in passes inside the engine; scripts are provider files on disk with digests — the discoverability surface for what fathom can run.
- **`list_projects`** — Projects are cached analysis state; scripts are code artefacts — no overlap.

### Failure modes

- Presence in the roster does not mean fathom runs the script: the il2cpp/mutation scripts are run_by_fathom false.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_scripts 1/1 PASS: 5 provider scripts listed with digests; FathomExportAnalysis.java flagged run_by_fathom with its recorded digest — the pack's discoverability evidence.

---
## `list_strings`

Defined-string inventory with addresses; offset/limit page the retained rows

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
list_strings({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

String census in two findings: defined strings and derived data strings (printable ASCII runs ≥ 4 bytes in initialized memory) — fixture: both empty, both totals 0.

Verify:
- The two findings answer different questions (defined vs derived); report both totals, not a merged count.
- String counts must reconcile with binary_overview's inventory count (0 on the fixture).

### Near-miss neighbours — when NOT to use this tool

- **`extract_iocs_with_context`** — IOC extraction consumes strings as its input set; list_strings is the census of that set.
- **`search_inventory`** — Inventory search matches a substring across functions/symbols/strings and returns the matching rows; list_strings is the unfiltered string census.

### Failure modes

- A defined-strings total of 0 with data strings present is normal for stripped binaries — read both findings before claiming 'no strings'.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_strings 1/1 PASS: defined strings and data strings are both empty, both findings reporting total 0.

---
## `search_byte_patterns`

Masked byte-pattern search over initialized memory ('48 8b ?? 05'; paged)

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
| `pattern` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
search_byte_patterns({
  "pattern": "55 48 89 e5",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Byte-pattern matches: matched count plus match rows (address, block, containing function) for hex byte pairs with ?? wildcards — fixture: pattern '55 48 89 e5' matches exactly once, at 00401000 in segment_0 inside entry (its prologue).

Verify:
- Verify a match's function attribution against list_functions / disassemble_bytes at the matched address.

### Near-miss neighbours — when NOT to use this tool

- **`search_instructions`** — Instruction search matches mnemonic/text in the listing; byte-pattern search matches raw bytes incl. data — patterns find what listing search cannot (undecoded bytes, data).
- **`detect_crypto_constants`** — The detector's roster is fixed and known-table-shaped; pattern search is caller-specified bytes.

### Failure modes

- Malformed pattern (not whole hex pairs / ??) → invalid_request naming the pattern grammar; the search never runs on a reinterpreted pattern.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). search_byte_patterns 2/2 PASS: '55 48 89 e5' matches exactly once at 00401000 in segment_0 inside entry, plus the adversarial refusal — pattern 'zz' refused invalid_request naming the pattern grammar.

---
## `search_instructions`

Instructions by exact mnemonic or rendered-text substring (paged)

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
| `match` | string (enum: mnemonic, text) | no | — |
| `offset` | integer | no | — |
| `query` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
search_instructions({
  "query": "RET",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Instruction matches for a query (mnemonic match mode selectable): matched count plus rows (address, text, containing function) — fixture: query 'RET' matches exactly 1, entry's final instruction at 0040100a.

Verify:
- Spot-check a match with disassemble_bytes at its address when the listing text matters.

### Near-miss neighbours — when NOT to use this tool

- **`search_byte_patterns`** — Byte patterns match raw bytes anywhere; instruction search matches decoded listing instructions only.
- **`find_anti_analysis_techniques`** — That applies a fixed indicator roster; instruction search is the caller's own query.

### Failure modes

- Matches are over the analyzed listing — bytes Ghidra did not decode as instructions cannot match, however suggestive they look.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). search_instructions 1/1 PASS: exactly one instruction matches 'RET' — the RET at 0040100a inside entry.

---
## `search_inventory`

Substring search across functions, symbols, and strings

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `query` | string | yes | — |
| `target` | string | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
search_inventory({
  "query": "entry",
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Cross-inventory substring search: function_matches, symbol_matches, and string match lists in one envelope — fixture: query 'entry' matches the function and the function symbol (one row each); string lists empty.

Verify:
- Use as the triage step, then verify the hit with the dedicated read (list_functions / list_names / list_strings) before citing it.
- Coverage is truncated on large programs — the call examines a bounded subset of the inventory (measured 71,258 of 221,724 items on a 13 MB subject, R-G4-1 lane 2026-12-22): an empty or short result is NOT evidence of absence.

### Near-miss neighbours — when NOT to use this tool

- **`list_functions / list_names / list_strings`** — The dedicated censuses are the unfiltered inventories of record; search_inventory is a substring view across all three at once.
- **`search_data_types`** — Data types are NOT in this inventory search — type queries route to search_data_types.

### Failure modes

- A hit in symbol_matches and function_matches for the same name is one entity seen twice, not two entities.
- UTF-16 strings are missed entirely (measured: a subject's UTF-16 save-message strings were invisible to this search and were found by raw byte-pattern scanning instead). For string-absence claims route to list_strings or search_byte_patterns, never to search_inventory alone. Evidence: hatch `~/workspace/lanhua-rg41-ghidra-20261222/RECORD.md` §7.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). search_inventory 1/1 PASS: 'entry' matches the function and the function symbol (one row each); string match lists are empty.
