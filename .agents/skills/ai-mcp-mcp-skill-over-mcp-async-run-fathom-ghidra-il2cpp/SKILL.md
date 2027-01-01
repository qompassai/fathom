---
name: ai-mcp-mcp-skill-over-mcp-async-run-fathom-ghidra-il2cpp
description: >-
  The IL2CPP trio over a seeded Ghidra project + script.json map: apply the map, decompile a method, read cross-references. Coverage is CONTRACT-ONLY: the suite proves the target_unavailable refusal for a missing project; the positive paths are environment-bound and unproven. Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `il2cpp_apply`, `il2cpp_decompile`, `il2cpp_xrefs`. Use when an IL2CPP Ghidra project and its script.json map exist (or are believed to exist) under fathom's roots and the map must be applied, a method decompiled, or cross-references read — or a caller must be told, precisely, what is and is not proven about these tools. Trigger keywords: fathom il2cpp, il2cpp_apply, il2cpp_decompile, il2cpp_xrefs, script.json method map, IL2CPP Ghidra project, target_unavailable contract.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - il2cpp_apply
    - il2cpp_decompile
    - il2cpp_xrefs
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Ghidra IL2CPP — apply, decompile, xrefs (contract-only)

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Three tools that operate on artefacts of a Unity IL2CPP analysis — an existing IL2CPP Ghidra project plus its script.json method map — which the eval sandbox cannot fabricate (its only binary fixture is a native ELF). Honesty is this skill's whole content: the ghidra suite (RUN 2026-12-19, fathom 0.9.9) proves, for each tool, exactly one behaviour — with no such project under the configured roots, the call refuses with target_unavailable naming the unresolved project path, before any engine work, and fabricates nothing. A seeded-project probe reached the next validation layer. No successful apply, decompile, or xref result is on record, and this skill claims none.

## The workflow — how the family composes

1. **Preconditions before any call.** A real IL2CPP Ghidra project (project + project_name, conventionally 'fathom') and its script.json method map must exist under the server's configured roots. Census first with the projects skill; if the project is not there, the only honest outcome is the refusal in step 2 — do not present it as a tool failure.
2. **Read the refusal correctly.** Missing project → `target_unavailable` naming the unresolved project path, before any engine work. That refusal is the suite-proven contract for all three tools (1/1 PASS each, as contract evals). The server stays alive; nothing was applied, decompiled, or cross-referenced.
3. **Order in a real (unproven) run.** `il2cpp_apply` is the write-class step — it applies the map's names/types onto the project (its annotation is not read-only; treat it with authoring-side approval discipline). Only after a successful apply do `il2cpp_decompile` (one named method's C) and `il2cpp_xrefs` (reference sets for target methods) have a mapped project to read. This ordering is the tools' documented shape, NOT a proven flow: no step past the refusal has suite evidence.
4. **Never substitute the native path.** Native ELF/Mach-O programs use the functions skill (analyze_function, get_function_xrefs); the IL2CPP tools read the script.json map world and do not operate on native listings, and vice versa.
5. **Report the coverage state verbatim.** Any summary of this family states: contract-only coverage — refusal proven, positive paths environment-bound and unproven. Upgrading that sentence requires a seeded-project suite run, which is a separate act.

Read-before-author routing: il2cpp_apply is this family's one write; it belongs to the authoring discipline (named project, named map, approval) even though it is rostered here with its read siblings, because the trio shares one precondition and one contract.

## `il2cpp_apply`

Apply a script.json method/string map to a Ghidra project (headless, idempotent)

- Provider: `ghidra-il2cpp` · class: `execute` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `map` | string | yes | — |
| `program` | string | no | — |
| `project` | string | yes | — |
| `project_name` | string | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
il2cpp_apply({
  "map": "@work:script.json",
  "project": "@work:no-such-il2cpp-project",
  "project_name": "fathom"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) for the environment-bound contract eval: the project deliberately does not exist under the sandbox roots.

### Output and verification

NO proven success output: the tool applies an IL2CPP script.json method map onto an existing IL2CPP Ghidra project (a write-class call). With no such project under the configured roots it refuses with target_unavailable naming the unresolved project path, before any engine work — that refusal is the only suite-proven behaviour.

Verify:
- Verify the refusal names the unresolved project path; a seeded-project probe reached the next validation layer, but no apply success is on record — do not cite one.
- Before any real run, confirm the project + map pair exists under the roots (project census via the projects skill) — the tool will not fabricate either.

### Near-miss neighbours — when NOT to use this tool

- **`il2cpp_decompile`** — Decompile READS one method's C from the project; apply WRITES the map's names/types onto the project — apply first in a real workflow, and never treat apply as a read.
- **`list_scripts`** — list_scripts shows the il2cpp provider script exists (run_by_fathom false for the il2cpp scripts); existence of the script is not evidence the tool's positive path ran.

### Failure modes

- Missing project → target_unavailable refusal; the tool never fabricates an IL2CPP result for a project that does not exist.
- Any claim of a successful apply on this evidence base is unsupported: contract-only coverage, stated plainly.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). CONTRACT-ONLY: the positive path is environment-bound (a real IL2CPP Ghidra project + script.json method map) and UNPROVEN by the suite; the suite proves only the target_unavailable refusal contract. il2cpp_apply 1/1 PASS (contract eval): with no IL2CPP project under the sandbox roots the call refuses target_unavailable naming the unresolved project path, and no result is fabricated.

---
## `il2cpp_decompile`

Decompile one IL2CPP method (by name or 0x RVA) with depth-1 callees

- Provider: `ghidra-il2cpp` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `game_namespaces` | array | no | — |
| `map` | string | no | — |
| `method` | string | yes | — |
| `program` | string | no | — |
| `project` | string | yes | — |
| `project_name` | string | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
il2cpp_decompile({
  "method": "entry",
  "project": "@work:no-such-il2cpp-project",
  "project_name": "fathom"
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) for the environment-bound contract eval: the project deliberately does not exist under the sandbox roots.

### Output and verification

NO proven success output: the tool decompiles one named method from an existing IL2CPP Ghidra project (with its script.json map). With no such project under the configured roots it refuses with target_unavailable naming the unresolved project path, before any engine work — that refusal is the only suite-proven behaviour.

Verify:
- Verify the refusal names the unresolved project path; no decompiled C for any IL2CPP method is on record from this suite.

### Near-miss neighbours — when NOT to use this tool

- **`il2cpp_xrefs`** — Xrefs reads the map's cross-references for target methods; decompile produces one method's C — both presuppose the same seeded project.
- **`analyze_function`** — analyze_function's decompile finding is for NATIVE Ghidra programs; IL2CPP method decompilation is this tool, on IL2CPP projects only.

### Failure modes

- Missing project → target_unavailable refusal; no C is fabricated for a method in a project that does not exist.
- Do not route native-ELF decompile questions here: the native path is analyze_function / get_function_pcode.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). CONTRACT-ONLY: the positive path is environment-bound (a real IL2CPP Ghidra project + script.json method map) and UNPROVEN by the suite; the suite proves only the target_unavailable refusal contract. il2cpp_decompile 1/1 PASS (contract eval): with no IL2CPP project under the sandbox roots the call refuses target_unavailable naming the unresolved project path, and no result is fabricated.

---
## `il2cpp_xrefs`

Reference census for IL2CPP addresses, callers grouped and namespace-classified

- Provider: `ghidra-il2cpp` · class: `read` ·
  profile packs: `ghidra` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `game_namespaces` | array | no | — |
| `map` | string | no | — |
| `program` | string | no | — |
| `project` | string | yes | — |
| `project_name` | string | yes | — |
| `targets` | array | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
il2cpp_xrefs({
  "project": "@work:no-such-il2cpp-project",
  "project_name": "fathom",
  "targets": [
    "0x401000"
  ]
})
```

Suite call args verbatim (ghidra.json, RUN 2026-12-19) for the environment-bound contract eval: the project deliberately does not exist under the sandbox roots.

### Output and verification

NO proven success output: the tool reads IL2CPP cross-references for target methods from an existing IL2CPP Ghidra project + script.json map. With no such project under the configured roots it refuses with target_unavailable naming the unresolved project path, before any engine work — that refusal is the only suite-proven behaviour.

Verify:
- Verify the refusal names the unresolved project path; no xref set for any IL2CPP target is on record from this suite.

### Near-miss neighbours — when NOT to use this tool

- **`il2cpp_decompile`** — Decompile yields one method's C; xrefs yields the reference sets for the target methods — read-side siblings over the same seeded project.
- **`get_function_xrefs`** — Native-program function xrefs (proven on the ELF fixture); IL2CPP xrefs come from the script.json map world, not the native listing.

### Failure modes

- Missing project → target_unavailable refusal; the tool never invents references for targets in a nonexistent project.

### Proof

Proof: fathom eval suite ghidra.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1, a deliberate contract FAIL on create_typedef, not this tool) (primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-ghidra.json`). CONTRACT-ONLY: the positive path is environment-bound (a real IL2CPP Ghidra project + script.json method map) and UNPROVEN by the suite; the suite proves only the target_unavailable refusal contract. il2cpp_xrefs 1/1 PASS (contract eval): with no IL2CPP project under the sandbox roots the call refuses target_unavailable naming the unresolved project path, and no result is fabricated.

## Guardrails

- Preconditions: a real IL2CPP Ghidra project and its script.json method map exist under the server's configured roots — census first with the projects skill; if the project is not there, the only honest outcome is the target_unavailable refusal.
- Forbidden: presenting any positive apply, decompile, or xref result as proven — coverage is CONTRACT-ONLY: the suite proves the target_unavailable refusal for a missing project, and the positive paths are environment-bound and unproven; substituting the native path (analyze_function, get_function_xrefs) for the IL2CPP tools, or the reverse — the two worlds do not operate on each other's listings.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: il2cpp_apply is this family's one write-class step and runs under authoring-side approval discipline (named project, named map) even though it is rostered with its read siblings.

## Outputs

- Artefacts: the IL2CPP readings and acts of record — the target_unavailable refusal where no project exists (the suite-proven contract), and, in a real seeded run, the applied map result, one named method's decompilation, and cross-reference sets, with the coverage state stated verbatim in every summary.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: the refusal is verified against the unresolved project path it names; a positive result reconciles against the script.json map it was applied from.
- Failure output: the tool's refusal verbatim, naming the target it failed on
