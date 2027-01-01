---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-processes
description: >-
  Inspect the managed runtime inside a seat target with fathom's mono family: attach through the seat-only collector, census the runtime's own metadata (assemblies, classes, fields, methods), find live instances of a class, and resolve one member to its native address, field offset, or static value. Covers 4 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `mono_attach`, `mono_enum`, `mono_instances`, `mono_resolve`. Use when a seat target's managed runtime must be attached, its assemblies/classes/fields/methods censused as the runtime reports them, the live instances of a class found, or one method or field resolved to an address, offset, or value. Trigger keywords: mono_attach, mono_enum, mono_instances, mono_resolve, Mono, IL2CPP, managed runtime census, FINDMONOMETHOD, live instances.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - mono_attach
    - mono_enum
    - mono_instances
    - mono_resolve
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Mono/IL2CPP inspection — attach, runtime census, instances, member resolution

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The mono family reads a managed runtime (Mono or IL2CPP) the way the runtime itself reports it — metadata first, heap second, members last. The discipline is attach discipline: nothing in this family works until `mono_attach` has bound the session to the runtime through the seat-only collector the target was launched with, and every later answer is read against the runtime kind that attach returned. Names are taken in the census's own form (Namespace.Name) and carried verbatim into the instance and resolve calls — a guessed class name that finds nothing proves nothing. All four tools are observe-class and default-deny without allow_tools entries; in the eval suite they carry refusal-contract-only coverage (no live seat target exists in the sandbox). The pre-existing lane skill `ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-runtime` carries the seat-side runtime-inspection practice; this folded skill is the tool-coverage record and does not duplicate it.

## The workflow — how the family composes

1. **`mono_attach` first, always**: it attaches through the seat-only collector the target was launched with and returns the runtime kind, the embedding surface, and the loaded-assembly count. A target the seat did not launch with the collector is refused; an unrecorded handle refuses access_denied; a bare PID refuses invalid_request ('never a bare PID'). Record the runtime kind — the instance search mechanism and the meaning of every later answer depend on it.
2. **`mono_enum` censuses the metadata** as the runtime reports it: what ∈ {assemblies, classes, fields, methods} (an unknown subject refuses invalid_request listing the four, before the seat check), with an optional substring filter. The census carries a content-derived id — identical runtime state reproduces the identical id — so cite the id with any count you quote; a changed id between calls means the runtime state changed, not that a count was misread.
3. **`mono_instances`** finds the live objects of one class, named in the census's own form. The answer names its search mechanism and bound (IL2CPP liveness calculation from the live static roots of every image, or the Mono static-root walk rooted in the class's own image) — an instance set is complete only relative to that named mechanism, so quote mechanism and bound with the count.
4. **`mono_resolve`** resolves exactly one member of one class: a method to its native code address (the FINDMONOMETHOD step), an instance field to its byte offset from the object base, or a static field to its value read through the runtime's own accessor. Both field and method, or neither, refuses invalid_request. A method address is scoped to this process run — cite it with the attach/census provenance; pair a field offset with a mono_instances result before reading memory at it (the native read itself belongs to the scan/dissect families).
5. **Refusal discipline**: every refusal here is a contract fact (no seat record, no collector, bad subject, bad member shape) — never an empty census, never 'the class does not exist'.

Seat-side managed-runtime practice lives in the lane skill `ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-runtime`; this skill is the per-tool contract record.

## `mono_attach`

Attach to the managed runtime (Mono or IL2CPP) inside a seat target through the seat-only collector the target was launched with: returns the runtime kind, its embedding surface, and the loaded-assembly count; refuses targets the seat did not launch with the collector

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes | Seat-session handle (seat-<16 hex>) issued for the target; runtime tools take the handle, never a bare PID |

Worked example (from the tool's probe/eval fixtures):

```json
mono_attach({
  "target": "seat-0000000000000000"
})
```

Suite call args (observe suite, RUN 2026-12-19): an unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

Attaches to the managed runtime (Mono or IL2CPP) inside the seat target through the seat-only collector the target was launched with: returns the runtime kind, its embedding surface, and the loaded-assembly count. Targets the seat did not launch with the collector are refused. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Attach is the precondition for every other mono tool in this family — record the runtime kind it returns; enum/instances/resolve answers are read against that runtime.
- An access_denied answer for an unrecorded handle proves the seat contract, not the absence of a managed runtime.

### Near-miss neighbours — when NOT to use this tool

- **`mono_enum (this skill)`** — censuses the attached runtime's metadata. Attaching is this tool, and it comes first.
- **`ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-runtime (lane skill)`** — the pre-existing lane skill for managed-runtime inspection over the seat — a different artefact; this folded skill covers the mono_* tool contract.

### Failure modes

- An unrecorded seat handle is refused access_denied (probed).
- A bare PID is refused invalid_request: runtime tools take a seat-session handle, never a bare PID (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). mono_attach 2/2 PASS: the access_denied refusal for an unrecorded seat handle, and the bare-PID invalid_request refusal. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

---
## `mono_enum`

Runtime metadata census of a seat target's managed runtime: assemblies, classes, fields, or methods as the runtime itself reports them, with an optional substring filter and a content-derived census id (identical runtime state reproduces the identical id)

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `filter` | string | no | Substring filter over the entry's name (classes match full name and assembly; fields and methods match Class.Name) |
| `target` | string | yes | Seat-session handle (seat-<16 hex>) issued for the target; runtime tools take the handle, never a bare PID |
| `what` | string (enum: assemblies, classes, fields, methods) | yes | The census subject |

Worked example (from the tool's probe/eval fixtures):

```json
mono_enum({
  "target": "seat-0000000000000000",
  "what": "assemblies"
})
```

Suite call args (observe suite, RUN 2026-12-19): a valid census subject against an unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

The managed runtime's own metadata census — assemblies, classes, fields, or methods as the runtime reports them — with an optional substring filter (classes match full name and assembly; fields and methods match Class.Name) and a content-derived census id: identical runtime state reproduces the identical id. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Cite the census id with any count quoted from the census — the id is how a later reader knows the runtime state did not change between calls.
- Class names are cited in the census's own form (Namespace.Name); mono_instances and mono_resolve take exactly that form.

### Near-miss neighbours — when NOT to use this tool

- **`mono_instances (this skill)`** — finds live heap instances of one class. The metadata census is this tool.
- **`dissect_structure (dissect skill)`** — native memory layout heuristics. Managed metadata as the runtime reports it is this tool.

### Failure modes

- An unknown census subject is refused invalid_request listing the four valid subjects (assemblies, classes, fields, methods) — argument validation fires before the seat check (probed).
- An unrecorded seat handle is refused access_denied (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). mono_enum 2/2 PASS: the access_denied refusal for a valid subject against an unrecorded handle, and the unknown-subject refusal listing the four valid subjects. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

---
## `mono_instances`

Find the live instances of one class on a seat target's managed heap; the answer names its search mechanism and bound (IL2CPP liveness calculation driven from the live static roots of every image, or the Mono static-root walk rooted in the class's own image)

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `class` | string | yes | Full class name as the runtime census reports it (Namespace.Name) |
| `target` | string | yes | Seat-session handle (seat-<16 hex>) issued for the target; runtime tools take the handle, never a bare PID |

Worked example (from the tool's probe/eval fixtures):

```json
mono_instances({
  "target": "seat-0000000000000000",
  "class": "Foo.Bar"
})
```

Suite call args (observe suite, RUN 2026-12-19): a class name against an unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

The live instances of one class on the target's managed heap; the answer names its search mechanism and bound — the IL2CPP liveness calculation driven from the live static roots of every image, or the Mono static-root walk rooted in the class's own image. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- The mechanism and bound are part of the answer: an instance set is complete only relative to the named mechanism — quote it with the count.
- The class name must be the census's own form (Namespace.Name) from mono_enum; a guessed name that finds nothing proves nothing.

### Near-miss neighbours — when NOT to use this tool

- **`mono_resolve (this skill)`** — resolves one member of a class to an address/offset/value. Finding the class's live objects is this tool.
- **`mono_enum (this skill)`** — censuses metadata (types that exist). Live instances of one type are this tool.

### Failure modes

- An unrecorded seat handle is refused access_denied (probed); a bare PID is never accepted.

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). mono_instances 1/1 PASS: the access_denied refusal for an unrecorded seat handle. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

---
## `mono_resolve`

Resolve one member of one class in a seat target's managed runtime: a method to its native code address (the FINDMONOMETHOD step), an instance field to its byte offset from the object base, or a static field to its value read through the runtime's own accessor

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `class` | string | yes | Full class name as the runtime census reports it (Namespace.Name) |
| `field` | string | no | Field name; exactly one of field or method |
| `method` | string | no | Method name; exactly one of field or method |
| `target` | string | yes | Seat-session handle (seat-<16 hex>) issued for the target; runtime tools take the handle, never a bare PID |

Worked example (from the tool's probe/eval fixtures):

```json
mono_resolve({
  "target": "seat-0000000000000000",
  "class": "Foo.Bar",
  "method": "Baz"
})
```

Suite call args (observe suite, RUN 2026-12-19): exactly one of field/method against an unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

One member of one class, resolved: a method to its native code address (the FINDMONOMETHOD step), an instance field to its byte offset from the object base, or a static field to its value read through the runtime's own accessor. Exactly one of field or method per call. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- A method's native address is scoped to this process run — cite it with the attach/census provenance, never as a durable address.
- A field offset is from the object base as the runtime reports it; pair it with a mono_instances result before reading memory at it.

### Near-miss neighbours — when NOT to use this tool

- **`mono_instances (this skill)`** — finds the class's live objects. Resolving one member is this tool.
- **`pointer_rescan (pointer-scans skill)`** — re-resolves native pointer chains. Managed member resolution through the runtime is this tool.

### Failure modes

- Supplying both field and method is refused invalid_request ('takes exactly one of 'field' or 'method''); supplying neither gives the identical refusal (probed).
- An unrecorded seat handle is refused access_denied (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). mono_resolve 2/2 PASS: the access_denied refusal for a well-formed one-member call against an unrecorded handle, and the both-members invalid_request refusal. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

## Guardrails

- Preconditions: the seat target was launched with the seat-only collector this family attaches through, and the target process is the one the task names.
- Forbidden: attaching to a target outside the seat, or to a process the task did not name; presenting a resolved member's address, offset, or static value from a different class or instance than the one named; inventing a tool, argument, or schema — call shapes come from the server's live registry.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the managed-runtime readings — the runtime census (assemblies, classes, fields, methods as the runtime reports them), the live instances found for a named class, and member resolutions (native address, field offset, or static value).
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: census counts quote the runtime's own metadata as returned; a resolution is carried only with the class and member it was resolved on.
- Failure output: the tool's refusal verbatim, naming the target it failed on
