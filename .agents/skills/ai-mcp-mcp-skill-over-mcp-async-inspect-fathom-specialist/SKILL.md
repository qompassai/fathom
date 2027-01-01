---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-specialist
description: >-
  Route single-format artefacts to fathom's specialist analysers: aotopsy and blutter for Flutter/Dart AOT, jadart for pseudo-Dart decompilation, and the BEAM, GPU code-object, and Fyrox .rgs censuses — with inspect_artifact as the identification step that routes to them. Covers 7 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `aotopsy_analyze`, `blutter_analyze`, `inspect_artifact`, `inspect_beam_module`, `inspect_gpu_code_object`, `inspect_rgs_scene`, `jadart_decompile`. Use when an artefact belongs to one specialist format — a Flutter app (libapp.so pair, APK/IPA), a BEAM module, an AMDGPU/offload code object, a Fyrox .rgs scene — or an unknown artefact must be identified before routing. Trigger keywords: aotopsy_analyze, blutter_analyze, inspect_artifact, inspect_beam_module, inspect_gpu_code_object, inspect_rgs_scene, jadart_decompile, Flutter, Dart AOT, libapp.so, BEAM, AMDGPU, Fyrox.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - aotopsy_analyze
    - blutter_analyze
    - inspect_artifact
    - inspect_beam_module
    - inspect_gpu_code_object
    - inspect_rgs_scene
    - jadart_decompile
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom specialist analysers — Flutter AOT, BEAM, GPU code objects, Fyrox scenes, generic artefacts

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

This cluster's workflow is a routing discipline, not a pipeline: identify the artefact class first, then call the ONE analyser that owns it. inspect_artifact is the identification step (byte-based identity/classification, or a bounded directory inventory) whose result routes the work. The Flutter trio shares one target class and splits by deliverable — blutter's asm/object-pool census, aotopsy's call-graph record, jadart's pseudo-Dart — and all three validate the artefact fail-closed before any external tool runs (bounded child processes, pinned tools, observe-class default-deny). The remaining three are single-format censuses that inventory and never decode/disassemble: BEAM chunks and atoms, GPU code objects, Fyrox scenes (binary form: cannot-establish, never guessed).

## The workflow — how the family composes

**Routing discipline — identify first, then the one owning analyser.**
1. **Identify**: if the artefact's class is not already established from bytes, `inspect_artifact` first (identity/classification from the bytes, not the extension; a bounded directory inventory for a tree). Its classification names the route.
2. **Flutter/Dart AOT** (directory holding the arm64-v8a libapp.so/libflutter.so pair, APK/IPA, bare libapp.so, iOS App binary): choose by deliverable — asm census + object pool (strings/constants, URL/credential-like entries as findings CANDIDATES) → `blutter_analyze`; call graph + dispatch table as a record (Dart version from banner/snapshot-hash evidence, never the profile label) → `aotopsy_analyze`; per-library pseudo-Dart preserved verbatim as evidence → `jadart_decompile`. All three validate fail-closed before running their pinned tool as a bounded child; observe-class, allowlist-named or the call is denied. blutter_frida.js is a referenced artifact only — never executed, never sent to a device.
3. **BEAM module** → `inspect_beam_module`: chunk inventory, atom-resolved imports/exports/locals/lambdas, Code-header cross-check; the opcode stream is inventoried, never decoded.
4. **GPU code object** (AMDGPU ELF, Clang offload bundle, host binary with embedded bundles) → `inspect_gpu_code_object`: target from e_flags, kernel symbols, metadata note; instructions inventoried, never disassembled.
5. **Fyrox .rgs scene** → `inspect_rgs_scene`: FTAX text form censused with its pool cross-check; the binary Visitor form is cannot-establish — never guessed into a node census.

One artefact, one analyser: running a second specialist 'for a second opinion' on the same bytes produces a different record type, not corroboration — cite the owning analyser's record for the claim class it owns.

## `aotopsy_analyze`

Flutter/Dart AOT call-graph analysis with the pinned aotopsy tool (Observe; default-deny until allowlist-named): validates the arm64-v8a libapp.so/libflutter.so pair as ELF data through the blutter rung's fail-closed validation, runs aotopsy as a bounded child process, and ingests its JSONL streams (functions, classes, string refs, dispatch table) plus the call graph as a first-class record, with endpoint and behavioural signals flagged as findings candidates. The Dart version derives from engine-banner and snapshot-hash evidence, never from aotopsy's profile label

- Provider: `aotopsy` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | no | Output directory under a configured target root; defaults to the state dir |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
aotopsy_analyze({
  "target": "<Flutter app directory holding libapp.so under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no Flutter app fixture (a directory holding libapp.so) exists; the graded call pointed at the renpy-tree fixture and graded the probed refusal naming the missing pair. Observe-class: default-deny until allowlist-named.

### Output and verification

Flutter/Dart AOT call-graph analysis with the pinned aotopsy tool: validates the arm64-v8a libapp.so/libflutter.so pair as ELF data through the blutter rung's fail-closed validation, runs aotopsy as a bounded child process, and ingests its JSONL streams (functions, classes, string refs, dispatch table) plus the call graph as a first-class record, with endpoint and behavioural signals flagged as findings candidates. The Dart version derives from engine-banner and snapshot-hash evidence, never from aotopsy's profile label.

Verify:
- Treat endpoint/behavioural signals as findings candidates, not confirmed behaviours — the record flags them for review.
- Confirm the pair validated as arm64-v8a ELF before citing any analysis field.

### Near-miss neighbours — when NOT to use this tool

- **`blutter_analyze`** — the blutter asm/object-pool census of the same Flutter pair. The call-graph record is this tool.
- **`jadart_decompile`** — pseudo-Dart decompilation of the same artefacts. Analysis records (call graph, dispatch table) are this tool; decompiled text is jadart's.

### Failure modes

- A target whose ELF pair fails validation never reaches the analyser: the validation refusal is the result, and no call graph is fabricated from an unvalidated pair.
- The Dart version is evidence-derived (banner + snapshot hash): a version quoted from aotopsy's profile label alone is a mis-citation of this tool.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). aotopsy_analyze 4/4 PASS: the contract refusal naming the missing libapp.so/libflutter.so pair on a non-Flutter directory, plus the missing-target, not-a-directory, and malformed-args legs. Contract-only coverage: no Flutter app fixture exists; only the pair-validation refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `blutter_analyze`

Flutter/Dart AOT analysis with the pinned blutter tool (Observe; default-deny until allowlist-named): validates the arm64-v8a libapp.so/libflutter.so pair as ELF data, runs blutter as a bounded child process, and ingests the asm census (libraries, classes, functions, symbols), the pp.txt object pool (strings and constants, with URL-like and credential-like entries flagged as findings candidates), and the objs.txt summary. blutter_frida.js is recorded as a referenced artifact only: never executed, never sent to a device

- Provider: `blutter` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | no | Output directory under a configured target root; defaults to the state dir |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
blutter_analyze({
  "target": "<Flutter app directory holding libapp.so under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no Flutter app fixture exists; the graded call pointed at the renpy-tree fixture and graded the probed refusal naming the missing pair. Observe-class: default-deny until allowlist-named.

### Output and verification

Flutter/Dart AOT analysis with the pinned blutter tool: validates the arm64-v8a libapp.so/libflutter.so pair as ELF data, runs blutter as a bounded child process, and ingests the asm census (libraries, classes, functions, symbols), the pp.txt object pool (strings and constants — URL-like and credential-like entries flagged as findings candidates), and the objs.txt summary. blutter_frida.js is recorded as a referenced artifact only: never executed, never sent to a device.

Verify:
- Read URL/credential flags as candidates requiring review — never enter a flagged string into a record as a working credential.
- Confirm ELF pair validation preceded the run before citing the census.

### Near-miss neighbours — when NOT to use this tool

- **`aotopsy_analyze`** — the call-graph analysis over the same pair. The asm census + object pool is this tool.
- **`jadart_decompile`** — pseudo-Dart decompilation. Blutter's census artefacts (asm, pp.txt, objs.txt) are this tool.

### Failure modes

- blutter_frida.js is never executed and never sent to a device — any workflow step proposing to run it is outside this tool's contract.
- Credential-like object-pool entries are findings candidates, not confirmed credentials: the flag is a string-shape judgement, stated as such.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). blutter_analyze 4/4 PASS: the contract refusal naming the missing pair on a non-Flutter directory, plus the missing-target, not-a-directory, and malformed-args legs. Contract-only coverage: no Flutter app fixture exists; only the pair-validation refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `inspect_artifact`

File identity and classification, or a bounded directory inventory

- Provider: `artifact` · class: `read` ·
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
inspect_artifact({
  "target": "<one file (or bounded directory) under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the unityfs-bundle game.bundle inspects with status complete, findings kind artifact, coverage examined 1 / exhaustive true / total 1.

### Output and verification

File identity and classification of one artefact, or a bounded directory inventory: what the file is, from its bytes — the first-pass identification other specialists route from.

Verify:
- Use the classification to route to the owning specialist, and cite the byte evidence for it.
- Carry coverage (examined/total) when the target was a directory — bounded means bounded.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_binary_layout`** — container layout and mitigation candidates of a binary. Identity/classification — or a bounded inventory — is this tool.
- **`census_game_tree (games census skill)`** — a whole game tree's engine fingerprint. One artefact's identity is this tool.

### Failure modes

- Classification comes from the bytes, not the extension: a renamed file is reported as what it is, and the discrepancy is the finding.
- A directory inventory is bounded: entries beyond the bound are a coverage fact, not silently omitted.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_artifact 4/4 PASS: the identity inspection exact on the bundle fixture (status complete, exhaustive coverage), the honest wrong-format answer, and the missing/malformed legs.

---
## `inspect_beam_module`

BEAM module census: IFF chunk inventory, atom table, imports, exports, locals, and lambdas resolved through the atom table, Code header cross-checked against the function tables, literal table walked as external terms; the opcode stream is inventoried, never decoded

- Provider: `beam` · class: `read` ·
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
inspect_beam_module({
  "target": "<one BEAM module (.beam) under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no BEAM module fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'missing the FOR1/BEAM form header of a BEAM module'.

### Output and verification

BEAM module census: IFF chunk inventory, atom table, imports, exports, locals, and lambdas resolved through the atom table, Code header cross-checked against the function tables, literal table walked as external terms. The opcode stream is inventoried, never decoded.

Verify:
- Resolve imports/exports through the atom table rows the census returns — an unresolved atom is a finding, not a name to guess.
- Cite chunk inventory and tables only; no opcode facts exist in the result.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_artifact`** — generic identity. BEAM chunk/atom structure is this tool.
- **`inspect_gpu_code_object`** — GPU code objects — the other single-format binary census here. BEAM modules are this tool.

### Failure modes

- The opcode stream is inventoried, never decoded: instruction-level behaviour claims did not come from this census.
- A Code header disagreeing with the function tables is a named cross-check failure, not a census that quietly picks one side.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_beam_module 4/4 PASS: the contract FOR1/BEAM header refusal (unsupported_target), plus the missing-target and malformed-args legs. Contract-only coverage: no BEAM module fixture exists; only the header-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `inspect_gpu_code_object`

GPU code-object census: a standalone AMDGPU ELF (target from e_flags, kernel symbols with descriptor presence, NT_AMDGPU_METADATA note decoded from MessagePack or YAML), a Clang offload bundle, or a host binary with bundles embedded; instruction streams are inventoried, never disassembled

- Provider: `gpu` · class: `read` ·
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
inspect_gpu_code_object({
  "target": "<AMDGPU code object / offload bundle / host binary under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no AMDGPU code-object or Clang offload-bundle fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'target is neither an AMDGPU code object nor a file carrying a Clang offload bundle'.

### Output and verification

GPU code-object census: a standalone AMDGPU ELF (target from e_flags, kernel symbols with descriptor presence, NT_AMDGPU_METADATA note decoded from MessagePack or YAML), a Clang offload bundle, or a host binary with bundles embedded. Instruction streams are inventoried, never disassembled.

Verify:
- Cite the target triple from e_flags and kernel symbols with descriptor presence as recorded.
- State which form was censused (standalone ELF, offload bundle, embedded) — the three are different records.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_binary_layout`** — generic binary layout. AMDGPU/offload structure is this tool.
- **`inspect_beam_module`** — BEAM modules. GPU code objects are this tool.

### Failure modes

- Instruction streams are inventoried, never disassembled: kernel behaviour claims did not come from this census.
- A host binary without embedded bundles, and a non-AMDGPU ELF, refuse by name — the target triple comes from e_flags, never from the filename.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_gpu_code_object 4/4 PASS: the contract refusal (unsupported_target naming both accepted forms), plus the missing-target and malformed-args legs. Contract-only coverage: no GPU code-object fixture exists; only the refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `inspect_rgs_scene`

Static Fyrox .rgs scene census: FTAX Visitor text form (node/field-type census, scene-graph pool cross-check, TypeUuid inventory); the binary Visitor form is reported cannot-establish, never guessed

- Provider: `fyrox` · class: `read` ·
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
inspect_rgs_scene({
  "target": "<one Fyrox .rgs scene file under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the unity-nonbundle stand-in target inspects with status partial and findings kind rgs_archive, coverage examined 1 / exhaustive false / total 1 — the honest partial the probe recorded for a non-scene target.

### Output and verification

Static Fyrox .rgs scene census: the FTAX Visitor text form (node/field-type census, scene-graph pool cross-check, TypeUuid inventory). The binary Visitor form is reported cannot-establish, never guessed.

Verify:
- Carry the partial status: text-form facts and cannot-establish aspects are different claim classes in the same result.
- Reconcile the node census against the scene-graph pool — the cross-check is part of the result.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_artifact`** — generic identity. Fyrox scene structure is this tool.
- **`census_game_tree (games census skill)`** — whole-tree fingerprinting. One .rgs scene's internal census is this tool.

### Failure modes

- The binary Visitor form is cannot-establish: a binary .rgs is never guessed into a node census.
- A pool cross-check failure is a named inconsistency in the scene, not a census error to retry away.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_rgs_scene 4/4 PASS: the scene inspection leg on the fixture (status partial, rgs_archive finding), the honest wrong-format answer, and the missing/malformed legs.

---
## `jadart_decompile`

Flutter/Dart AOT pseudo-Dart decompilation with the pinned jadart tool (Observe; default-deny until allowlist-named): validates the target (APK/IPA zip, bare libapp.so, iOS App Mach-O binary, or a directory holding one) as container data through fail-closed ELF, Mach-O, and zip validation, runs jadart as a bounded child process in JSON mode, and ingests the snapshot header, the class tree, the function census, the string pool, and the constants table, plus jadart's byte-exact verify gates and the exported per-library pseudo-Dart preserved verbatim as evidence. Jadart's typed JSON errors map one-for-one onto fathom typed errors with their type and offset detail intact

- Provider: `jadart` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | no | Output directory under a configured target root; defaults to the state dir |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
jadart_decompile({
  "target": "<APK/IPA, libapp.so, iOS App binary, or directory holding one, under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no Flutter artefact fixture exists; the graded call pointed at the renpy-tree fixture and graded the probed refusal. Observe-class: default-deny until allowlist-named.

### Output and verification

Flutter/Dart AOT pseudo-Dart decompilation with the pinned jadart tool: validates the target (APK/IPA zip, bare libapp.so, iOS App Mach-O binary, or a directory holding one) as container data through fail-closed ELF, Mach-O, and zip validation, runs jadart as a bounded child process in JSON mode, and ingests the snapshot header, class tree, function census, string pool, and constants table, plus jadart's byte-exact verify gates and the exported per-library pseudo-Dart preserved verbatim as evidence. Jadart's typed JSON errors map one-for-one onto fathom typed errors with type and offset detail intact.

Verify:
- Cite pseudo-Dart as jadart's reconstruction and keep it verbatim when it enters evidence — do not edit it into 'source'.
- Read typed errors with their offset detail; a mapped error is diagnostic evidence, not a generic failure.

### Near-miss neighbours — when NOT to use this tool

- **`blutter_analyze`** — the asm/object-pool census of the same pair. Pseudo-Dart decompilation is this tool.
- **`aotopsy_analyze`** — call-graph analysis records. Decompiled per-library text is this tool.

### Failure modes

- Pseudo-Dart is a reconstruction, preserved verbatim as evidence: it is never presented as the original Dart source.
- A target failing container validation (ELF/Mach-O/zip) never reaches jadart — the typed validation error, with its offset detail, is the result.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). jadart_decompile 4/4 PASS: the contract refusal on a non-Flutter directory target, plus the missing-target, wrong-format, and malformed-args legs. Contract-only coverage: no Flutter artefact fixture exists; only the validation-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

## Guardrails

- Preconditions: the artefact is identified first (inspect_artifact) before any specialist analyser is chosen — routing on an extension or a guess is not identification.
- Forbidden: running a specialist analyser on an artefact its identification did not route to it; presenting a pseudo-Dart decompilation (jadart) as the original source; reporting a census count the analyser did not produce.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the specialist readings — Flutter/Dart AOT analyses (aotopsy, blutter), the jadart pseudo-Dart decompilation, and the BEAM, GPU code-object, and Fyrox .rgs censuses, each preceded by its inspect_artifact identification.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: every specialist reading names the identification that routed to it; counts quote the analyser's own output.
- Failure output: the tool's refusal verbatim, naming the target it failed on
