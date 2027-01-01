---
name: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-ghidra-projects
description: >-
  Open a binary through fathom's Ghidra read side: program overview, project and cache state, analysis status, analyzer and option censuses — and the one deliberately unimplemented tool, list_open_programs, whose refusal is the contract. Covers 10 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `analysis_status`, `binary_overview`, `get_program_options`, `get_project_info`, `list_analyzers`, `list_open_programs`, `list_option_groups`, `list_project_files`, `list_projects`, `project_info`. Use when a binary must be opened or identified through Ghidra, its analysis state or analyzer/option configuration must be read, a cached project's contents must be censused, or a caller expects an open-programs listing that this build refuses by design. Trigger keywords: fathom ghidra project, binary_overview, analysis_status, list_projects, project_info, list_open_programs, get_program_options, list_analyzers, Ghidra cache, auto-analysis state.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - analysis_status
    - binary_overview
    - get_program_options
    - get_project_info
    - list_analyzers
    - list_open_programs
    - list_option_groups
    - list_project_files
    - list_projects
    - project_info
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Ghidra projects — open, overview, and analysis state

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries a
> one-line summary, and its full section (call shape, worked example,
> verification, near-miss neighbours, failure modes, proof) lives in
> `references/tool-catalogue.md`; the layer's coverage index maps each
> tool to this skill. Generated from the tools' live schemas (fathom
> 0.9.9, tools/list of 2026-12-19) plus reviewed operator enrichment.
> Where this file and the live server disagree, the live server
> wins — re-derive with `session_info` and a fresh tools/list.

Every Ghidra read in fathom starts here: is the target readable, what program did Ghidra make of it, is it analyzed, and what does the cached project hold? Fathom is stateless per call — there is no open-program session — so these ten tools divide into engine reads of the imported program (binary_overview, analysis_status, the analyzer/option censuses, project_info), state-dir reads that never start the engine (get_project_info, list_projects, list_project_files), and one designed refusal (list_open_programs, SPEC §4). All facts below are proven against the proof-subject-binary ELF fixture by the ghidra eval suite (RUN 2026-12-19, fathom 0.9.9).

## The workflow — how the family composes

1. **Cheap state first.** `get_project_info` and `list_projects` read only the state dir — no engine runs. Use them to learn whether a target is already cached before paying a first-import cost; a cold cache (both booleans false) is a true reading, not an error.
2. **`binary_overview` is the opening read.** It imports (first time: Ghidra auto-analysis runs once; later calls re-open the cached project with -noanalysis) and returns program identity, memory blocks, and the inventory counts every later claim reconciles against. A missing target refuses `target_unavailable` and an unimportable file fails `execution_failure` naming the import — neither is a partial overview, and neither is retried by guessing.
3. **Confirm analysis before trusting derived reads.** `analysis_status` gives the analyzed verdict and the enabled-analyzer count; `list_analyzers` is the roster behind the count. The two must agree. Function-level reads (the functions skill) presuppose this step.
4. **Options in two moves.** `list_option_groups` for the group skeleton and counts, then `get_program_options` paged to `matched` — the first 100-row page is never the whole 170-option set.
5. **`project_info` vs `list_project_files`.** project_info is Ghidra's own report of the project; list_project_files is fathom's census of the cached domain files, which is honestly empty (total 0) until an engine run populates the cache — read the cache as it stands, never invent the program file.
6. **`list_open_programs` is not implemented — route around it, never through it.** Fathom holds no session (SPEC §4); the tool refuses every call with capability_unavailable / not_implemented and points at `list_projects`. An agent that reports 'no programs open' from this refusal has fabricated state.

Read-before-author routing: everything in this skill is a read. Any step that would CHANGE the program — creating or renaming functions, labels, types, comments, applying documentation — belongs to the authoring sibling skills of the ghidra pack, not this one; finish the read-side picture here and hand off.

## Operator evidence — environment of record (2026-12-22)

Measured against the deployed build by the R-G4-1 lane (evidence: hatch `~/workspace/lanhua-rg41-ghidra-20261222/RECORD.md` §7); these facts bind every Ghidra skill in the pack, not just this one:

- **`FATHOM_GHIDRA_SCRIPT_DIR` must be set** in the fathom server's environment. Without it every Ghidra tool fails `provider_unavailable` ("FathomExportAnalysis.java not found") — that failure is environmental, not a target or server defect. Seat value of record: primo `/home/phaedrus/.GH/Qompass/fathom/crates/fathom-native/ghidra`.
- **Ghidra 12.2 headless rejects project paths containing an element starting with `.`** — no project under `~/.local/…`. Scratch projects live at a plain path (the R-G4-1 lane used primo `~/fathom-ghidra-projects/`).
- **Script authors:** the decompiler package is `ghidra.app.decompiler`, not `ghidra.app.decompile` — the wrong name costs a failed run before it is diagnosed.

## Tool catalogue — one line per tool

The full per-tool sections live in `references/tool-catalogue.md`, in the order below: call shape, worked example, output and verification, near-miss neighbours, failure modes, and proof for every tool. The one-line summaries below are the routing index; the catalogue sections are the contract.

Names the catalogue sections use that this index does not otherwise repeat — error codes, argument and field names, and near-miss neighbour tools: `analyzers_enabled`, `analyzers_total`, `get_property`, `list_scripts`.

## `analysis_status`

Whether the cached program is auto-analyzed, and analyzer enablement counts Full section: `references/tool-catalogue.md`.

---
## `binary_overview`

Program identity, memory map, and inventory counts Full section: `references/tool-catalogue.md`.

---
## `get_program_options`

Program options with types and values, optionally one group (paged) Full section: `references/tool-catalogue.md`.

---
## `get_project_info`

Fathom's cached Ghidra project for the target, read from the state dir Full section: `references/tool-catalogue.md`.

---
## `list_analyzers`

Auto-analysis analyzers recorded in the program, with enablement (paged) Full section: `references/tool-catalogue.md`.

---
## `list_open_programs`

Open programs — not implemented: fathom is stateless per call and holds no open-program session (SPEC §4); see list_projects Full section: `references/tool-catalogue.md`.

---
## `list_option_groups`

Program option groups with option counts (paged) Full section: `references/tool-catalogue.md`.

---
## `list_project_files`

Domain files in the target's cached Ghidra project (paged) Full section: `references/tool-catalogue.md`.

---
## `list_projects`

Fathom's per-subject Ghidra project caches in the state dir (paged) Full section: `references/tool-catalogue.md`.

---
## `project_info`

The target's cached Ghidra project as Ghidra reports it Full section: `references/tool-catalogue.md`.

## Guardrails

- Preconditions: the target binary or cached project is the one the task names, and cheap state reads (get_project_info, list_projects) have established whether it is already cached before any engine-costly import is paid for.
- Forbidden: treating list_open_programs as a working listing — it is deliberately unimplemented in this build and its refusal is the contract; reporting derived reads (function-level facts) before analysis_status confirms the program is analyzed; inventing a tool, argument, or schema — call shapes come from the server's live registry.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the Ghidra read-side readings — binary_overview's program identity, memory blocks and inventory counts; analysis_status with its enabled-analyzer count reconciled against the list_analyzers roster; the analyzer and option censuses; and the state-dir project reads (projects, project files, project info).
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: binary_overview's inventory counts are the expectation every later claim reconciles against; analysis_status and list_analyzers must agree before derived reads are trusted.
- Failure output: the tool's refusal verbatim, naming the target it failed on
