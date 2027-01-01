---
name: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-javascript
description: >-
  Analyse JavaScript with fathom's js pack: static analysis of a JS/Electron
  application (modules, require graph, IPC channels), the built-bundle census
  (entry points, map pairing, recoverability), ASAR archive inspection and
  packed-entry extraction with slip-safe skips, source-map v3 parsing with
  position mapping, embedded-source recovery, and V8-coverage line matching
  against a static file. Covers 7 fathom tools (full section each). Use when a
  JS/Electron application's structure or IPC surface must be analysed, a built
  web bundle censused, an ASAR archive inventoried or its packed entries
  extracted, a source map parsed, position-mapped or its embedded sources
  recovered, or runtime coverage matched line by line to a static file.
  Trigger keywords: analyze_javascript_application, census_js_bundle,
  extract_asar, inspect_asar, inspect_source_map, match_js_runtime_code,
  recover_source_map_sources, Electron analysis, IPC channels, bundle census,
  ASAR, source map, VLQ, V8 coverage.
allowed-tools: Read Grep Glob Bash Write Edit
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the js pack tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - analyze_javascript_application
    - census_js_bundle
    - extract_asar
    - inspect_asar
    - inspect_source_map
    - match_js_runtime_code
    - recover_source_map_sources
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom JavaScript analysis — app analysis, bundle census, ASAR, source maps, runtime matching

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The js pack answers four different questions about JavaScript, and the workflow is mostly routing between them. What is this application (source tree: modules, graph, IPC boundaries) — `analyze_javascript_application`. What did the build ship (bundle: files, entry points, which chunks have maps and which are honestly unknown) — `census_js_bundle`. What is inside this Electron archive — `inspect_asar` reads, `extract_asar` writes, in that order. What do the maps and the runtime say — `inspect_source_map` censuses one map and maps positions, `recover_source_map_sources` returns only the sources actually embedded (never a mappings reconstruction), and `match_js_runtime_code` lines a static file up against V8 coverage by script identity. Every tool is static: nothing in this pack executes the code it analyses.

## The workflow — how the family composes

1. **Name the artefact shape first**: source tree → step 2; built bundle → step 3; .asar archive → step 4; loose .map or coverage document → step 5. A text-only tree or file is an honest empty/'other' census from steps 2–3, not an error to retry.
2. **Source tree — `analyze_javascript_application`**: package identity, module inventory, resolved/external/unresolved graph, IPC pairing counts. Unmatched channels are findings to carry into any boundary claim.
3. **Bundle — `census_js_bundle`**: inventory with hashes, entry points, per-chunk map pairing, recovered-source census, string census for unmapped chunks. Status partial naming unmapped files is the normal shape of a real bundle: those chunks' sources are unknown, and every later step respects that.
4. **ASAR — `inspect_asar` before `extract_asar`, always**: the inventory (entries, offsets, unpacked flags, subject hash) is what the extraction manifest is reconciled against. Extraction writes packed entries only: unpacked entries skip (their bytes live outside the archive), traversal entries skip without counting their bytes, and coverage.exhaustive + the limitation text state the partiality. manifest_sha256 is sandbox-volatile (it embeds the absolute target path) — reconcile on counts, not that hash.
5. **Maps and runtime**: `inspect_source_map` for one map's census and position mapping (line+column together, or neither; mapped=false is a complete answer for an uncovered position). `recover_source_map_sources` for embedded text — verify each recovered source against its sha256, and treat not_recoverable as terminal for that source from that map. `match_js_runtime_code` only when the coverage document names the target file — a different file's coverage refuses, by design.

Stop conditions: a bad-VLQ or wrong-version map refuses at both map tools — no best-effort decode exists to fall back on; a truncated ASAR fails before any write; a missing target refuses target_unavailable at every tool in the pack. None of these is routed around by renaming, re-encoding, or hand-parsing in the lane.

## `analyze_javascript_application`

Static analysis of a JS/Electron application: modules, graph, IPC boundaries

- Provider: `javascript` · class: `read` ·
  profile packs: `js` (and `full`)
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
analyze_javascript_application({
  "target": "@ref:js-app"
})
```

Suite eval call args (js suite, analyze_javascript_application__electron-app, RUN 2026-12-19, probe-js): the crafted Electron app — package.json fixture-app 1.0.0, main.js requiring electron + ./lib/util.js, preload.js. Fixtures by gen_js.py, twin-generation byte-identical.

### Output and verification

Findings: package identity (fixture-app 1.0.0, main main.js, dependency electron), the module inventory (3 modules, main.js flagged electron=true), the module graph (exactly one resolved relative edge main.js -> lib/util.js, 'electron' external, nothing unresolved), and the IPC boundary census — literal channels paired across the handle/invoke and on/send patterns (fixture:greet, fixture:ping), counts channels=2 paired=2 unmatched=0. Envelope status complete with coverage examined 3. Static analysis only: nothing is executed. Read-class.

Verify:
- Reconcile the graph against the inventory: every resolved edge's endpoints are inventoried modules; externals and unresolved are named separately, never merged.
- An unmatched IPC count above 0 is a finding to carry, not noise — a channel with only one side is a boundary defect candidate.
- An honest empty census (text-only tree: no modules, empty graph, coverage 0, status complete) is a result, not a failure — do not re-run hunting for modules that are not there.

### Near-miss neighbours — when NOT to use this tool

- **`census_js_bundle (this skill)`** — censuses a BUILT bundle (generated files, entry points, source-map pairing). A source-tree application's modules/graph/IPC are this tool.
- **`census_combined_app (core census skill)`** — the whole-app census (Python backend + JS frontend + their seam). A JS/Electron application alone, with its IPC boundaries, is this tool.

### Failure modes

- Missing target: whole-call target_unavailable — no module graph is fabricated for an unreadable tree.
- Tree with no JS (plain-text file only): NOT an error — an honest empty census (empty modules, empty graph, coverage examined 0, status complete).

### Proof

Proof: fathom eval suite js.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 32/32 PASS (primo mirror `evals/suites/js.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-js.json`). analyze_javascript_application 3/3 PASS: the crafted Electron app's package, 3-module inventory, single resolved edge with 'electron' external, and both IPC channels paired (2/2/0) are exact; a missing target refuses and a JS-free tree returns the honest empty census..

---
## `census_js_bundle`

Built-web-app bundle census: file inventory, entry points (HTML references,              vite/webpack/esbuild manifests), the chunk graph, source-map pairing, the              recovered-source census per map, and a structural string census for              generated files without maps

- Provider: `javascript` · class: `read` ·
  profile packs: `js` (and `full`)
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
census_js_bundle({
  "target": "@ref:js-bundle"
})
```

Suite eval call args (js suite, census_js_bundle__built-bundle, RUN 2026-12-19, probe-js): the crafted built bundle — index.html module-script -> assets/app.js with sourceMappingURL=app.js.map, assets/chunk.js unmapped.

### Output and verification

Findings: the file inventory with per-file hashes classed by kind (fixture: 4 files — generated_js 2, source_map 1, html 1), entry points resolved from HTML references and bundler manifests (the single entry assets/app.js via index.html's module script), the chunk graph, source-map pairing (app.js paired with assets/app.js.map — 3 segments, 2 sources, 1 with embedded content sha256 2bf28849…; chunk.js has NO map), the recovered-source census per map, a structural string census for unmapped generated files (3 string literals counted), and — critically — status partial with the unmapped chunk.js named as an unknown: its sources are NOT claimed recoverable. Supports the SPEC 6.1 detail/page views like the other census tools. Read-class.

Verify:
- Carry status partial and the named unmapped files into any recovery plan — an unmapped chunk's sources are unknown, not absent-by-proof.
- Check pairing per file: a bundle is not 'mapped' because one chunk has a map.
- Inventory hashes are the identity evidence for the bundle's files; cite them when a later leg (match/recover) claims to speak about the same bytes.

### Near-miss neighbours — when NOT to use this tool

- **`analyze_javascript_application (this skill)`** — the source-tree analysis (modules, require graph, IPC). A built bundle's inventory/entry points/map pairing are this tool.
- **`inspect_source_map (this skill)`** — parses ONE .map file deeply (segments, position mapping). The bundle-wide pairing and recovered-source census are this tool.
- **`recover_source_map_sources (this skill)`** — returns the actual embedded source text of one map. The census counts recoverability; it returns no source text.

### Failure modes

- Missing target: whole-call target_unavailable — no inventory is fabricated.
- Plain-text file as target: NOT misclassified — the census inventories exactly that one file as kind 'other' (fixture sha256 87ebb7cd…), zero entry points, zero generated files, status complete.

### Proof

Proof: fathom eval suite js.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 32/32 PASS (primo mirror `evals/suites/js.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-js.json`). census_js_bundle 3/3 PASS: the crafted bundle's 4-file inventory with fixture hashes, the single HTML entry point, the app.js/map pairing with its recovered-source census, and the partial status naming the unmapped chunk are exact; missing refuses and a text file is honestly classed 'other'..

---
## `extract_asar`

Extract the packed entries of an ASAR archive into an output directory under a target root, with a sha256 manifest; unpacked entries and paths that would escape the output directory are reported in the manifest, never written

- Provider: `asar` · class: `observe` ·
  profile packs: `js` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_asar({
  "output_dir": "@work:out",
  "target": "@ref:js-asar/app.asar"
})
```

Suite eval call args (js suite, extract_asar__valid-archive, RUN 2026-12-19, probe-js): the crafted ASAR holds lib/util.js (40 B), main.js (21 B), package.json (41 B). The set also proves the unpacked-variant and zip-slip archives.

### Output and verification

Extraction of the archive's PACKED entries into output_dir under a target root, with a SHA-256 manifest: files_written / bytes_written (fixture: 3 files, 102 B), entries (4, including the lib directory), skipped (0), exhaustive coverage, status complete. Unpacked entries are skipped, never written — their bytes live outside the archive (unpacked variant: only packed.txt written, 13 B; skipped 1; coverage honestly non-exhaustive with a limitation naming the skipped entries). A path that would escape the output directory (the slip archive's ../evil.txt) is skipped and reported, never written, and its bytes do NOT count toward bytes_written (slip fixture: files_written 1, bytes 5 — ok.txt only). Note: manifest_sha256 is sandbox-volatile (the manifest text embeds the sandbox-absolute target path; FORMAT D2 normalized in the suite) — the counts are the stable evidence. Observe-class (it writes).

Verify:
- Reconcile files_written + skipped against inspect_asar's entry inventory for the same archive before trusting an extraction.
- Check coverage.exhaustive and the limitation text: a non-exhaustive extraction with named skips is a partial deliverable, stated as such.
- Never cite manifest_sha256 across sandboxes — it embeds the absolute target path.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_asar (this skill)`** — the read-only archive inventory (entries, offsets, unpacked flags). Extracting the packed bytes is this tool — inspect first, extract second.

### Failure modes

- Truncated archive (12 B): fails with 'file too small to be an ASAR archive' before anything is written.
- Traversal entries are per-entry skips in the manifest, not whole-call failures and never writes outside output_dir.

### Proof

Proof: fathom eval suite js.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 32/32 PASS (primo mirror `evals/suites/js.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-js.json`). extract_asar 4/4 PASS: the valid archive writes all 3 packed files (102 B) exhaustively, the unpacked entry is skipped with non-exhaustive coverage and a naming limitation, the ../evil.txt slip entry is skipped without its bytes counting, and the truncated archive fails before any write..

---
## `inspect_asar`

ASAR archive inventory: entries, sizes, offsets, unpacked flags

- Provider: `asar` · class: `read` ·
  profile packs: `js` (and `full`)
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
inspect_asar({
  "target": "@ref:js-asar/app.asar"
})
```

Suite eval call args (js suite, inspect_asar__valid-archive, RUN 2026-12-19, probe-js): the same crafted ASAR extract_asar proves against (header_bytes 152, data_start 160).

### Output and verification

The archive inventory, read-only: summary counts (fixture: entry_count 4, file_count 3, total_file_bytes 102, unpacked_entries 0), the header layout (header_bytes 152, data_start 160), per-entry name/size/offset (lib directory; lib/util.js 40 B @0, main.js 21 B @40, package.json 41 B @61), and the subject sha256 (d98526ae… on the fixture). Unpacked entries are listed with offset null and a limitation stating their bytes live outside the archive (unpacked variant: 1 of 2 entries, total_file_bytes 18). Read-class.

Verify:
- Check the subject sha256 against the archive file before reconciling an extraction against this inventory.
- An unpacked entry's offset is null by fact, not by omission — route it outside extract_asar's promise.

### Near-miss neighbours — when NOT to use this tool

- **`extract_asar (this skill)`** — writes the packed entries out with a manifest. The inventory question (what is in the archive, where, how big) is this tool and writes nothing.

### Failure modes

- Truncated archive (12 B): unsupported_target 'file too small to be an ASAR archive' — never a partial inventory, never a panic.
- Plain text: unsupported_target 'bad ASAR size pickle' — arbitrary bytes are not treated as an archive.
- Missing file: target_unavailable before any parsing.

### Proof

Proof: fathom eval suite js.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 32/32 PASS (primo mirror `evals/suites/js.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-js.json`). inspect_asar 5/5 PASS: the crafted archive's counts, header layout, and per-entry offsets are exact, the unpacked variant lists its loose entry with null offset and the outside-archive limitation, and truncated / wrong-format / missing inputs each refuse by name..

---
## `inspect_source_map`

Source-map v3 parsing: sources, sourcesContent presence, segments, and generated-to-original position mapping

- Provider: `javascript` · class: `read` ·
  profile packs: `js` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `generated_column` | integer | no | — |
| `generated_line` | integer | no | — |
| `target` | string | yes | Path to a .map file under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
inspect_source_map({
  "target": "@ref:js-source-map/app.js.map"
})
```

Suite eval call args (js suite, inspect_source_map__valid-map, RUN 2026-12-19, probe-js): the crafted v3 map — file app.js, sources src/orig.ts + src/other.ts, names [greet], mappings 'AAAAA,UAEI;AAGH'. The set's position evals hand-decode the VLQ as ground truth.

### Output and verification

The v3 map census: version (3), generated file (app.js), sources_count 2, names_count 1, segment_count 3, and per-source sourcesContent presence exactly as authored ([false, true] on the fixture). With BOTH generated_line and generated_column supplied, a second source_position finding maps the position by greatest-lower-bound segment: (0,12) -> the segment at generated column 10 -> src/orig.ts line 2, column 4, name null; (1,0) -> line 5, column 1 via the cumulative-delta decode across the ';' line break. A position no segment covers (line 9) reports mapped=false with original null — never an invented position. Without a position, exactly one finding is returned. Read-class.

Verify:
- A position answer is a GLB claim: cite the covering segment's generated position alongside the original position it returns.
- mapped=false with original null is a complete answer for an uncovered position — do not retry with nearby positions hunting for a mapping to report.
- Content presence is per source: [false, true] means recovery (recover_source_map_sources) can return only the second source's text.

### Near-miss neighbours — when NOT to use this tool

- **`recover_source_map_sources (this skill)`** — returns the embedded sourcesContent text itself, with hashes. This tool censuses the map and maps positions; it returns no source text.
- **`census_js_bundle (this skill)`** — pairs maps to chunks across a whole bundle. One map's internals and position mapping are this tool.

### Failure modes

- Bad VLQ (mappings 'A!A' — '!' is not a base64-VLQ digit): invalid_request naming the invalid digit — never a best-effort decode, never a panic, no segment census emitted.
- Version-2 map: unsupported_target 'source-map version must be 3, found Some(2)' — other versions are not silently accepted. Non-.map target: unsupported_target 'target is not a .map file' before any parsing.
- Half a position (generated_line without generated_column): invalid_request — the pair must be supplied together; the missing coordinate is never guessed.
- Missing file: target_unavailable, no map census emitted.

### Proof

Proof: fathom eval suite js.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 32/32 PASS (primo mirror `evals/suites/js.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-js.json`). inspect_source_map 9/9 PASS: the crafted map's counts and content presence are exact, both hand-decoded VLQ positions map correctly (GLB and cross-line cumulative deltas), an uncovered line reports mapped=false honestly, and bad-VLQ / wrong-version / non-map / missing / half-position inputs each refuse by name..

---
## `match_js_runtime_code`

Runtime code match: line a static JS file up with what actually executed, from a V8 coverage document (Node/Electron/Chromium), reporting executed and not-executed lines and per-function call counts

- Provider: `javascript` · class: `read` ·
  profile packs: `js` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `coverage` | string | yes | Path to a V8 coverage JSON document under a configured target root |
| `target` | string | yes | Path to the static JS file under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
match_js_runtime_code({
  "coverage": "@ref:js-runtime/coverage.json",
  "target": "@ref:js-runtime/app.js"
})
```

Suite eval call args (js suite, match_js_runtime_code__coverage-pair, RUN 2026-12-19, probe-js): the crafted V8 coverage document against the 4-line static app.js (sha256 133a9132…).

### Output and verification

The line-up of a static JS file against a V8 coverage document (Node/Electron/Chromium): executed_lines and not_executed_lines (fixture: executed [1,3,4], not-executed [2] — the planted neverUsed function's line), function_count 3 with per-function call counts (top-level 1, add 1, neverUsed 0) and per-function executed flags, and target_sha256 pinning the static file the verdicts describe. The coverage entry must name the target file — matching is by script identity, not by shape. Read-class.

Verify:
- Check target_sha256 against the static file on disk — line verdicts describe exactly those bytes and no other version of the file.
- A count-0 function is reported executed=false with its lines in not_executed_lines; cross-check the two views agree before citing either.

### Near-miss neighbours — when NOT to use this tool

- **`analyze_javascript_application (this skill)`** — the STATIC analysis (modules, graph, IPC) with no execution data. What actually ran, per line, is this tool.
- **`inspect_source_map (this skill)`** — maps generated positions back to original sources. Runtime execution against the generated file itself is this tool.

### Failure modes

- Coverage naming a different file (no matching script entry): unsupported_target — a static file is never lined up against another file's execution, and no line verdicts are emitted.
- Non-JSON coverage (plain text): unsupported_target 'coverage is not a JSON document' — never parsed leniently into verdicts.
- Missing coverage file: target_unavailable before any matching.

### Proof

Proof: fathom eval suite js.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 32/32 PASS (primo mirror `evals/suites/js.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-js.json`). match_js_runtime_code 4/4 PASS: the crafted coverage lines up exactly (executed [1,3,4], the neverUsed line not-executed, call counts 1/1/0), and mismatched-script / non-JSON / missing coverage inputs each refuse by name with no verdicts emitted..

---
## `recover_source_map_sources`

Source-map source recovery: return each source's embedded sourcesContent with its sha256, byte and line counts; sources without embedded content are reported not-recoverable, never invented

- Provider: `javascript` · class: `read` ·
  profile packs: `js` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes | Path to a .map file under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
recover_source_map_sources({
  "target": "@ref:js-source-map/app.js.map"
})
```

Suite eval call args (js suite, recover_source_map_sources__embedded-sources, RUN 2026-12-19, probe-js): the same crafted v3 map inspect_source_map censuses (sources src/orig.ts without content, src/other.ts with embedded content).

### Output and verification

Per-source recovery from one v3 map: sources WITH embedded sourcesContent are returned verbatim with sha256, byte and line counts (fixture: src/other.ts — 'export const x = 1;', 19 B, 1 line, sha256 2bf28849…); sources WITHOUT embedded content are reported not_recoverable with null content/hash — their text is never reconstructed from the mappings. Counts recovered_count / not_recoverable_count (1/1 of 2 on the fixture); status partial with the gap named as an unknown (sources without embedded content). Read-class.

Verify:
- Verify a recovered source against its reported sha256 before treating it as the original text.
- not_recoverable is terminal for that source from this map: the original text must come from elsewhere (the bundle census's unknowns say the same for unmapped chunks) — never from a mappings reconstruction presented as recovery.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_source_map (this skill)`** — censuses the map (counts, content presence, position mapping) and returns no source text. The text itself is this tool.
- **`census_js_bundle (this skill)`** — counts recoverable sources per map across a bundle. Recovering one map's sources is this tool.

### Failure modes

- Bad-VLQ map: invalid_request naming the invalid digit — no sources are recovered from a map that does not parse.
- Non-.map target (a plain .js file): unsupported_target 'target is not a .map file' — JS source is not treated as its own recovery.

### Proof

Proof: fathom eval suite js.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 32/32 PASS (primo mirror `evals/suites/js.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-js.json`). recover_source_map_sources 3/3 PASS: the embedded source is recovered verbatim with its pinned hash while the content-less source is honestly not_recoverable (status partial, gap named), and bad-VLQ / non-map inputs refuse by name..

## Guardrails

- Preconditions: the target application, bundle, ASAR archive, or source map is in hand as a file tree or file; packed-entry extraction runs slip-safe skips, never an unchecked unpack.
- Forbidden: executing code from the analysed application or archive (analysis is static); claiming embedded-source recovery beyond what the source map actually carries.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is missing / not the artefact class the tool names — the refusal is the result.
- Owner-escalation acts: none in the read path; acting on recovered sources follows the calling lane's own authorization.

## Outputs

- Artefacts: the application analysis (modules, require graph, IPC channels), the bundle census, the ASAR inventory or extracted entries, and source-map parses / position mappings / recovered sources.
- Homes: the calling lane's record home (extraction targets named by the calling task); this skill writes nothing of its own.
- Formats: the fathom tools' own result shapes; source-map work is source-map v3.
- Verification: census counts are deterministic over the same artefact; V8-coverage matches are line-exact against the static file.
- Failure output: the tool's refusal verbatim (missing target, JS-free tree, malformed map), naming the artefact it failed on.
