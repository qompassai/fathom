---
name: ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-processes
description: >-
  Work a seat target at the process level with fathom: run allowlisted programs confined with captured output and hashes, dissect live structures into typed layouts (one window, or many instances compared), and dry-run then apply symmetric fathom-patch-script/1 patch scripts. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `capture_process`, `dissect_compare`, `dissect_structure`, `patch_apply`, `patch_check`. Use when an allowlisted helper program must be run confined with its output captured as evidence, a live structure's typed layout must be recovered or instances compared to isolate a changed field, or a patch script must be checked and then applied or reverted against a seat target. Trigger keywords: capture_process, dissect_compare, dissect_structure, patch_apply, patch_check, fathom-patch-script/1, structure dissection, patch script, allow_programs.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - capture_process
    - dissect_compare
    - dissect_structure
    - patch_apply
    - patch_check
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom process work — confined capture, structure dissection, and patch scripts

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Three acts, one order of operations: capture → dissect → patch. `capture_process` is the family's only non-seat verb and its gate is a config allowlist (allow_programs, by program name) — in the eval harness it is refusal-contract-only because the runner sandbox cannot set allow_programs (finding OBS-F2). The dissect pair reads live memory through the seat handle; the patch pair is the family's write edge: `patch_check` is the mandatory dry-run and `patch_apply` (execute-class) is the only verb here that writes target memory, all-or-nothing on enable and byte-exact on disable, with every apply recorded in the session table. In the eval suite the seat tools carry refusal-contract-only coverage; capture's happy path is likewise unproven there. Two pre-existing lane skills cover neighbouring practice — `ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures` (structure work) and `ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts` (scripted patching over the seat); this folded skill is the tool-coverage record and cross-references both without duplicating them.

## The workflow — how the family composes

1. **`capture_process` only for allowlisted programs**: argv's program must be named in the config's allow_programs; the refusal names the program and the remediation, and an empty argv refuses invalid_request before any allowlist check. Execute-class: without an allow_tools entry the default-deny refusal fires first — read access_denied as policy, never as 'the program failed'. A capture is evidence only with its exit code and output hashes cited.
2. **Dissect before patching — `dissect_structure`** recovers one window's typed layout (offset, width, guessed type, evidence) from value-pattern heuristics; pass compare_address (a second instance) or guess hints to sharpen it — hints outrank heuristics, and types stay cited as guesses until something stronger proves them. The result is session-table-ready under its content-derived struct-<16 hex> name. **`dissect_compare`** is the multi-instance form (2..16 addresses): the shared layout plus the fields whose bytes vary, with exact differing ranges — the tool for isolating the one field that changed. Claims are scoped to the instances compared.
3. **`patch_check` always before `patch_apply`**: the script is data (fathom-patch-script/1: {format, name, patches: [{name, site, expect, write}]}), never code. The check parses it (a foreign format string or a string site refuses invalid_request naming the required shape), resolves every site (AOB / module_offset / pointer_chain), and verifies the original-byte asserts — writing nothing. Script validation fires before any seat work: a zero-patch script refuses on the 1..=256 count bound.
4. **`patch_apply` executes one symmetric half**: mode=enable asserts the originals then writes, all-or-nothing — a failed assert means nothing was written, and a partial apply is not a state this tool produces; mode=disable restores the enable record's captured originals byte-exactly. Every apply appends a patch record carrying the seat session's named-gap authorisation to the session table at path — read that record back, and after a disable verify the restored bytes against the captured originals.
5. **Refusal discipline**: seat tools take seat-<16 hex> handles only (a bare PID refuses invalid_request); an unrecorded handle refuses access_denied and nothing is written. A refusal at any step stops the order — no patching over an unchecked script, no dissecting a target the seat did not issue.

The lane skills `ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures` and `ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts` carry the deeper seat practice; this skill is the per-tool contract record for the five verbs.

## `capture_process`

Run an allowlisted command confined, capturing output, exit, timing, and hashes

- Provider: `process` · class: `execute` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `command` | array | yes | argv; the program must be allowlisted by name in config |

Worked example (from the tool's probe/eval fixtures):

```json
capture_process({
  "command": [
    "echo",
    "hello-fathom"
  ]
})
```

Suite call args (observe suite, RUN 2026-12-19). In the eval harness every capture is refused (finding OBS-F2: the runner sandbox config has no allow_programs surface) — the example is the suite's, and the refusal is the proven behaviour there.

### Output and verification

For an allowlisted program: the confined run's captured output, exit, timing, and hashes. The program must be named in the config's allow_programs — the allowlist is by program name, not by argv shape. No outputSchema is published on the wire. Class fact (live schema): execute-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Cite the exit code and output hashes from the reply; a capture is evidence only with them.
- An access_denied refusal names the program and the remediation — read it as 'not allowlisted', never as 'the program failed'.

### Near-miss neighbours — when NOT to use this tool

- **`session_info (core census skill)`** — reports server identity and config state. Running a confined command is this tool.
- **`observe_browser (android/browser skill)`** — observes a web page in headless Chromium. Capturing a local allowlisted program's output is this tool.

### Failure modes

- Without an allow_programs entry the call is refused access_denied naming the program and the remediation (probed identically for 'echo', 'true', 'sh').
- An empty argv is refused invalid_request "argument 'command' must not be empty" before any allowlist check (probed).
- Without a per-eval allow_tools entry the execute-class default-deny refusal fires first, naming the default-deny policy and the allow_tools remedy (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). capture_process 3/3 PASS: the allow_programs access_denied refusal (the harness cannot allowlist programs — finding OBS-F2), the empty-argv refusal firing before the allowlist check, and the execute-class default-deny refusal. REFUSAL-CONTRACT-ONLY coverage: the happy path (a confined run's captured output) is unproven by this suite — it needs a runner config extension, not a fathom change — and is not claimed here.

---
## `dissect_compare`

Dissect two or more instances of one structure in a seat target: the shared typed layout, the fields whose bytes vary across instances, and the exact differing byte ranges — the comparison that isolates the one field that changed

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `addresses` | array | yes | The instance addresses, each a number or a 0x… / decimal string |
| `guess` | array | no | Caller field hints that outrank the heuristics: [{offset, type, size?, name?}] with type one of u8, i8, u16, i16, u32, i32, u64, i64, f32, f64, pointer, bytes, unknown |
| `name` | string | no | Name for the structure; default is its content-derived struct-<16 hex> id |
| `size` | integer | yes | Window size in bytes |
| `target` | string | yes | Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted |

Worked example (from the tool's probe/eval fixtures):

```json
dissect_compare({
  "target": "seat-0000000000000000",
  "addresses": [
    "0x1000",
    "0x2000"
  ],
  "size": 64
})
```

Suite call args (observe suite, RUN 2026-12-19): two instance addresses against an unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

For two or more instances (2..16) of one structure in a seat target: the shared typed layout, the fields whose bytes vary across instances, and the exact differing byte ranges — the comparison that isolates the one field that changed. Caller guess hints outrank the heuristics. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Cite varying fields with their differing byte ranges from the reply; 'the instances differ' without ranges is not the comparison.
- A field constant across these instances is not proven constant in general — the claim is scoped to the instances compared.

### Near-miss neighbours — when NOT to use this tool

- **`dissect_structure (this skill)`** — dissects one window (optionally sharpened by one compare_address). The multi-instance varying-field comparison is this tool.
- **`compare_artifacts (core census skill)`** — byte-compares two files. Comparing live structure instances in a process is this tool.

### Failure modes

- An unrecorded seat handle is refused access_denied (probed); a bare PID is never accepted as a target.
- Fewer than 2 or more than 16 addresses fall outside the schema's bounds (minItems 2, maxItems 16).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). dissect_compare 1/1 PASS: the access_denied refusal for a well-formed call against an unrecorded seat handle. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

---
## `dissect_structure`

Dissect one structure window in a seat target into a typed field layout (offset, width, guessed type, evidence) from value-pattern heuristics, sharpened by a second instance when compare_address is given; returns a session-table-ready dissected structure whose default name is its content id

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `address` | — | yes | An address in the target: a number, or a 0x… / decimal string |
| `compare_address` | — | no | A second instance of the same structure; its evidence sharpens the guesses (multi-instance comparison) |
| `guess` | array | no | Caller field hints that outrank the heuristics: [{offset, type, size?, name?}] with type one of u8, i8, u16, i16, u32, i32, u64, i64, f32, f64, pointer, bytes, unknown |
| `name` | string | no | Name for the structure; default is its content-derived struct-<16 hex> id |
| `size` | integer | yes | Window size in bytes |
| `target` | string | yes | Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted |

Worked example (from the tool's probe/eval fixtures):

```json
dissect_structure({
  "target": "seat-0000000000000000",
  "address": "0x1000",
  "size": 64
})
```

Suite call args (observe suite, RUN 2026-12-19): a structure window against an unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

A typed field layout for one window (offset, width, guessed type, evidence) from value-pattern heuristics, sharpened when compare_address names a second instance; caller guess hints outrank the heuristics. The result is a session-table-ready dissected structure whose default name is its content-derived struct-<16 hex> id. Window size 1..1048576 bytes. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Field types are heuristic guesses with stated evidence — cite them as guesses, and prefer a guess-hint or a second instance before building on a type.
- The content-derived name is stable for identical bytes: cite the struct id when handing the structure to session_table.

### Near-miss neighbours — when NOT to use this tool

- **`dissect_compare (this skill)`** — compares 2..16 instances to isolate varying fields. One window's layout is this tool.
- **`mono_enum (mono skill)`** — censuses managed-runtime metadata as the runtime reports it. Native memory layout heuristics are this tool.

### Failure modes

- A bare PID target is refused invalid_request explaining that runtime tools take a seat-session handle, never a bare PID (probed).
- An unrecorded seat handle is refused access_denied (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). dissect_structure 2/2 PASS: the access_denied refusal for an unrecorded seat handle, and the bare-PID invalid_request refusal. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

---
## `patch_apply`

Apply one symmetric half of a patch script to a seat target (mode=enable writes the script's bytes after asserting the originals, all-or-nothing; mode=disable restores the enable record's captured originals byte-exactly); every apply appends a patch record carrying the seat session's named-gap authorisation to the session table at 'path'

- Provider: `process` · class: `execute` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `mode` | string (enum: enable, disable) | yes | Which symmetric half to execute |
| `path` | string | yes | Session-table path the patch records land in (a bare name lands under the state dir's session-tables/); created bound to the target when absent |
| `script` | — | yes | A patch script (fathom-patch-script/1) as JSON text or a JSON object: {format, name, patches: [{name, site, expect, write}]} — data, never code |
| `target` | string | yes | Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted |

Worked example (from the tool's probe/eval fixtures):

```json
patch_apply({
  "target": "seat-0000000000000000",
  "script": {
    "format": "fathom-patch-script/1",
    "name": "evalpatch",
    "patches": [
      {
        "name": "x",
        "site": {
          "kind": "aob",
          "pattern": "48 8B"
        },
        "expect": "48",
        "write": "49"
      }
    ]
  },
  "mode": "enable",
  "path": "eval-table"
})
```

Suite call args verbatim (observe suite, RUN 2026-12-19): a well-formed one-patch script against an unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

Applies one symmetric half of a fathom-patch-script/1 script: mode=enable writes the script's bytes after asserting the originals, all-or-nothing; mode=disable restores the enable record's captured originals byte-exactly. Every apply appends a patch record carrying the seat session's named-gap authorisation to the session table at path. The script is data, never code. No outputSchema is published on the wire. Class fact (live schema): execute-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Run patch_check first: an apply over an unchecked script has no dry-run evidence behind it.
- After enable, the session table at path carries the patch record — read it back; after disable, verify the restored bytes against the captured originals.
- Enable is all-or-nothing: a partial apply is not a state this tool produces; if any assert fails, nothing was written.

### Near-miss neighbours — when NOT to use this tool

- **`patch_check (this skill)`** — dry-runs the script and writes nothing. Applying is this tool, and only after the check.
- **`ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts (lane skill)`** — the pre-existing lane skill for scripted patching over the seat — a different artefact; this folded skill covers the patch_apply/patch_check tool contract.

### Failure modes

- A script with zero patches is refused invalid_request on the patch-count bound ('carries 1..=256 patches, not 0') before any seat work (probed).
- An unrecorded seat handle is refused access_denied and nothing is written (probed).
- A bare PID is never accepted as a target.

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). patch_apply 2/2 PASS: the access_denied refusal for a well-formed script against an unrecorded seat handle (nothing written), and the zero-patch invalid_request refusal firing before any seat work. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

---
## `patch_check`

Dry-run a patch script against a seat target: parse it, resolve every site (AOB / module_offset / pointer_chain), and verify the original-byte asserts; writes nothing — failures are reported per patch with named reasons

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `script` | — | yes | A patch script (fathom-patch-script/1) as JSON text or a JSON object: {format, name, patches: [{name, site, expect, write}]} — data, never code |
| `target` | string | yes | Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted |

Worked example (from the tool's probe/eval fixtures):

```json
patch_check({
  "target": "seat-0000000000000000",
  "script": {
    "format": "fathom-patch-script/1",
    "name": "evalpatch",
    "patches": [
      {
        "name": "x",
        "site": {
          "kind": "aob",
          "pattern": "48 8B"
        },
        "expect": "48",
        "write": "49"
      }
    ]
  }
})
```

Suite call args verbatim (observe suite, RUN 2026-12-19): the script parses cleanly and the call then refuses the unrecorded seat handle — the seat refusal, not a parse error, is what proves the script shape valid.

### Output and verification

A dry-run verdict: the script parsed, every site (AOB / module_offset / pointer_chain) resolved, and the original-byte asserts verified — or per-patch failures with named reasons. Writes nothing. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- A clean check is the precondition for patch_apply, not a substitute for it — the check writes nothing.
- Read failures per patch with their named reasons; one failing patch blocks the apply's all-or-nothing enable.

### Near-miss neighbours — when NOT to use this tool

- **`patch_apply (this skill)`** — executes the enable/disable half. Checking is this tool.
- **`scan_aob (memory-scans skill)`** — searches for a pattern and reports hits. Resolving a script's sites and verifying its byte asserts is this tool.

### Failure modes

- A script with a foreign format string is refused invalid_request naming the required format ('fathom-patch-script/1', probed).
- A string site instead of the internally tagged PatchSite object is refused invalid_request naming the expected shape ('expected internally tagged enum PatchSite', probed).
- An unrecorded seat handle is refused access_denied after the script parses cleanly (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). patch_check 3/3 PASS: the access_denied refusal after a clean parse (proving the script shape), the foreign-format refusal, and the malformed-site refusal. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

## Guardrails

- Preconditions: the seat target is named and the program to run is on the seat's allow_programs allowlist; patch scripts are fathom-patch-script/1 and are dry-run (patch_check) before any patch_apply.
- Forbidden: running a program not on the allowlist, or widening the allowlist from inside this skill; applying a patch that has not passed patch_check in the same session; leaving a patch applied that the task asked to revert — apply and revert are symmetric and both are verified.
- Stop conditions: patch_check disagrees with the target's current bytes, or a dissection window does not close over the structure — stop and name it; no patch is forced onto a mismatched target.
- Owner-escalation acts: allowlist changes and any target outside the seat's named-gap authorization stay Owner acts.

## Outputs

- Artefacts: the confined capture (program output + hashes), the typed structure layouts (single-window and multi-instance comparisons), and the patch check/apply/revert results.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: captures are hashed at capture time; a patch is verified by read-back after apply and after revert; structure layouts reproduce over the same instances.
- Failure output: the tool's refusal verbatim, naming the target it failed on
