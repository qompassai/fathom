# Fathom Ghidra projects — open, overview, and analysis state — full tool sections

> The full per-tool sections for `ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects`, generated with
> the skill body from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. The
> SKILL.md body carries the routing, the workflow, and a one-line
> summary per tool; the sections below are the contract detail.
> Where this file and the live server disagree, the live server
> wins — re-derive with `session_info` and a fresh tools/list.

## `analysis_status`

Whether the cached program is auto-analyzed, and analyzer enablement counts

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
analysis_status({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Envelope whose first finding is the analysis finding: `analyzed` (bool), the analyzed option's presence, `analyzers_enabled` of `analyzers_total`, plus coverage accounting over every analyzer examined.

Verify:
- Cross-check analyzers_enabled/total against list_analyzers on the same target — the two must agree (27 of 30 on the fixture).
- Re-run after any first import: fathom auto-analyzes once at import and re-opens the cached project with -noanalysis, so the counts are stable, not a progress reading.

### Near-miss neighbours — when NOT to use this tool

- **`list_analyzers`** — list_analyzers enumerates all 30 analyzers with per-analyzer enablement; analysis_status is the summary verdict (analyzed? + enabled count). Use the list when you need WHICH analyzers ran.
- **`binary_overview`** — binary_overview is program identity and inventory (language, blocks, counts); it says nothing about analysis state.

### Failure modes

- Missing target → whole-call refusal coded target_unavailable; no analysis state is fabricated for an unread binary.
- Reading `analyzed: true` as 'analysis just ran' is wrong: it reports the cached program's recorded state.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). analysis_status 1/1 PASS: on the fixture the cached program is auto-analyzed — analyzed true, 27 of 30 analyzers enabled, coverage examined 30.

---
## `binary_overview`

Program identity, memory map, and inventory counts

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
binary_overview({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Envelope with a program finding (name, language id, image base, compiler spec), the memory-block list (name, start–end, size), and an inventory finding (function / symbol / string counts, truncated flag).

Verify:
- Check the inventory counts against list_functions / list_names / list_strings on the same target before citing them downstream.
- Confirm segment spans reconcile with the file size (fixture: segment_0 spans the whole 4107-byte file).

### Near-miss neighbours — when NOT to use this tool

- **`project_info`** — project_info reports the Ghidra PROJECT holding the program (name, folders, file accounting); binary_overview reports the PROGRAM itself. Open with binary_overview for the binary, project_info for the container.
- **`get_project_info`** — get_project_info reads only the state dir (cache presence, no engine run); binary_overview runs the engine and reads the imported program.

### Failure modes

- Missing target → target_unavailable refusal; no overview document is emitted.
- Unimportable file (e.g. the 3-byte \x7fEL stub) → execution_failure naming the failed Ghidra import; the tool never returns an empty or guessed overview.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). binary_overview 3/3 PASS: fixture identity (subject.elf, x86:LE:64:default, base 00400000, gcc), segment_0 spanning the whole file, inventory 1 function / 2 symbols / 0 strings; plus both adversarial refusals (missing target → target_unavailable; unimportable stub → execution_failure).

---
## `get_program_options`

Program options with types and values, optionally one group (paged)

- Provider: `ghidra` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `group` | string | no | — |
| `limit` | integer | no | — |
| `offset` | integer | no | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
get_program_options({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

A page of program option records (group, name, value) with `matched` reporting the full recorded count — paging metadata never poses as the whole set (fixture: matched 170, default page 100).

Verify:
- Compare matched against the per-group counts from list_option_groups (they sum to the same total).
- Page with offset/limit until retained rows equal matched before claiming a complete options census.

### Near-miss neighbours — when NOT to use this tool

- **`list_option_groups`** — list_option_groups gives the 5 groups and their sizes only; get_program_options returns the option rows themselves.
- **`get_property`** — get_property reads a USER property-map value at an address; program options are Ghidra's recorded program settings — different stores.

### Failure modes

- Treating the first 100-row page as all 170 options is the standing misread; matched is the denominator.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_program_options 1/1 PASS: matched is 170 recorded options and the default page returns exactly the 100-row limit.

---
## `get_project_info`

Fathom's cached Ghidra project for the target, read from the state dir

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
get_project_info({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

State-dir-only record (no engine run): cache_present, project_present, cached_exports list, and the constant project_name 'fathom'; cache_dir is a volatile per-subject sandbox path.

Verify:
- Use it as the cheap pre-check before any engine-backed read: cache_present false means the next engine call pays the first-import + auto-analysis cost.
- Never cite cache_dir as a stable path — it is per-subject and volatile.

### Near-miss neighbours — when NOT to use this tool

- **`project_info`** — project_info asks GHIDRA about the project (engine run; folders, program path); get_project_info only inspects fathom's state dir and never starts the engine.
- **`list_projects`** — list_projects censuses every cached project in the state dir; get_project_info is about ONE target's cache state.

### Failure modes

- In a fresh sandbox both booleans are false and cached_exports is empty — that is a true cold-cache reading, not an error.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). get_project_info 1/1 PASS: cold-cache contract — cache_present and project_present both false in a fresh sandbox, cached_exports empty, project_name 'fathom'.

---
## `list_analyzers`

Auto-analysis analyzers recorded in the program, with enablement (paged)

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
list_analyzers({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

The program's auto-analysis analyzer roster in name order, each with its enabled flag (fixture: 30 analyzers; ASCII Strings enabled, Aggressive Instruction Finder disabled).

Verify:
- The enabled count must equal analysis_status's analyzers_enabled on the same target (27 of 30 on the fixture).

### Near-miss neighbours — when NOT to use this tool

- **`analysis_status`** — analysis_status is the summary (analyzed? + 27/30); list_analyzers is the per-analyzer roster behind that count.
- **`list_scripts`** — list_scripts lists fathom's provider Ghidra SCRIPTS (with digests); analyzers are Ghidra's built-in analysis passes — not scripts.

### Failure modes

- Do not infer an analyzer ran on THIS binary from its enabled flag alone; enablement is program configuration, analysis_status carries the analyzed verdict.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_analyzers 1/1 PASS: 30 analyzers in name order with the recorded enablement (ASCII Strings on, Aggressive Instruction Finder off), matching analysis_status's 27-of-30 summary.

---
## `list_open_programs`

Open programs — not implemented: fathom is stateless per call and holds no open-program session (SPEC §4); see list_projects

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
list_open_programs({})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

No success output exists: every call refuses with capability_unavailable, details carrying status not_implemented and the SPEC §4 reference, pointing at list_projects. CONTRACT-ONLY coverage — the suite proves the refusal contract, not a program list.

Verify:
- Verify the refusal shape, not a list: error code capability_unavailable + status not_implemented; then route to list_projects for the census you actually wanted.

### Near-miss neighbours — when NOT to use this tool

- **`list_projects`** — THE substitute: fathom is stateless per call and holds no open-program session, so the cached-project census is list_projects. Never present list_open_programs as returning an empty list.
- **`list_project_files`** — list_project_files censuses domain files inside ONE target's project; it is not a session listing either.

### Failure modes

- Any client that treats the refusal as 'no programs open' fabricates state — the tool is unimplemented by design (SPEC §4), not empty.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_open_programs 1/1 PASS — CONTRACT-ONLY (availability contract): the suite proves the capability_unavailable / not_implemented refusal and that no program list is fabricated; there is no positive path to prove in this build.

---
## `list_option_groups`

Program option groups with option counts (paged)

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
list_option_groups({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

The option-group census: group names with per-group option counts (fixture: 5 groups — Analyzers 147, Program Information 18, Disassembler 3, Decompiler 1, Specification Extensions 1; 170 total).

Verify:
- Group counts must sum to get_program_options' matched (170 on the fixture).

### Near-miss neighbours — when NOT to use this tool

- **`get_program_options`** — get_program_options returns the option ROWS (paged); list_option_groups returns only the group skeleton and counts — use it to pick a group filter first.

### Failure modes

- Citing a group count as the option values: this tool never returns values.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_option_groups 1/1 PASS: 5 groups listed with Analyzers carrying 147 and Program Information 18 of the 170 total options.

---
## `list_project_files`

Domain files in the target's cached Ghidra project (paged)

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
list_project_files({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Domain-file census of the target's cached project: a files list with total. Read against a cache no engine run has populated, the true answer is empty with total 0.

Verify:
- An empty census before any engine-backed call is expected, not a defect — run binary_overview (or any engine read) first, then re-census if the file list matters.
- Never invent the program file entry the cache does not yet hold.

### Near-miss neighbours — when NOT to use this tool

- **`project_info`** — project_info reports the project's own accounting (folders, file_count as Ghidra reports it); list_project_files is fathom's domain-file census of the cached project — related, differently sourced.
- **`list_projects`** — list_projects censuses projects across the state dir; list_project_files is inside ONE target's project.

### Failure modes

- Fresh-sandbox total 0 is cache state, not evidence the binary failed to import — check with binary_overview.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_project_files 1/1 PASS: against the subject's unpopulated cached project the census is honestly empty (total 0) rather than inventing the program file.

---
## `list_projects`

Fathom's per-subject Ghidra project caches in the state dir (paged)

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

Worked example (from the tool's probe/eval fixtures):

```json
list_projects({})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

Census of per-subject Ghidra project caches under the state dir: projects list with total, plus a limitation line naming the scanned ghidra root (a volatile sandbox path).

Verify:
- Empty with total 0 in a fresh sandbox is the true state; after an engine-backed read of a target, re-run to see its cache appear.

### Near-miss neighbours — when NOT to use this tool

- **`list_open_programs`** — list_open_programs is the unimplemented session view (capability_unavailable by design); list_projects is the real census of what fathom has cached.
- **`get_project_info`** — get_project_info is one target's cache record; list_projects is the whole state dir.

### Failure modes

- Do not treat the limitation line's sandbox path as a stable location to cite or script against.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). list_projects 1/1 PASS: fresh sandbox returns an empty projects list with total 0 and the limitation naming the scanned per-subject cache root.

---
## `project_info`

The target's cached Ghidra project as Ghidra reports it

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
project_info({
  "target": "@ref:proof-subject-binary/subject.elf"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) against the proof-subject-binary fixture (hand-crafted minimal ELF64, entry at 00401000, 4107 bytes); the @ref target is the suite's fixture reference.

### Output and verification

The project as Ghidra reports it: project name ('fathom'), the program's project path (/subject.elf), folder census (fixture: folder_count 1, the root folder), and file_count in the project's own accounting.

Verify:
- Cross-check the program path against binary_overview's program name before chaining project-level claims to program-level reads.

### Near-miss neighbours — when NOT to use this tool

- **`get_project_info`** — get_project_info never runs the engine (state-dir cache record only); project_info is the engine's own report of the project — prefer project_info when the cache may be stale.
- **`binary_overview`** — binary_overview is the program (identity, blocks, inventory); project_info is its container project.

### Failure modes

- file_count is the project's own accounting at read time (0 on the fixture read) — do not reconcile it against list_project_files' census as if they were the same counter.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). project_info 1/1 PASS: project named 'fathom', program at /subject.elf, single root folder (folder_count 1).
