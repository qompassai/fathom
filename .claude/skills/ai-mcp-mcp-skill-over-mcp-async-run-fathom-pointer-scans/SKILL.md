---
name: ai-mcp-mcp-skill-over-mcp-async-run-fathom-pointer-scans
description: >-
  Work fathom's pointer and watchpoint family over a seat target: snapshot the pointer graph as a deterministic pointermap, scan it backwards for restart-surviving pointer chains, re-resolve chains against a live target or a second map, and arm, read, and clear hardware data watchpoints. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `pointer_rescan`, `pointer_scan`, `pointermap_snapshot`, `watch_clear`, `watch_hits`, `watch_set`. Use when an address found in a live target must be turned into a restart-surviving pointer chain, chains must be re-validated after a restart or against a second snapshot, or a memory address must be watched for writes/accesses with an exact hit census. Trigger keywords: pointer_rescan, pointer_scan, pointermap_snapshot, watch_clear, watch_hits, watch_set, pointermap, ptrmap-, pointer chain, watchpoint, watch-<16 hex>, hardware watch.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - pointer_rescan
    - pointer_scan
    - pointermap_snapshot
    - watch_clear
    - watch_hits
    - watch_set
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom pointer scans and watchpoints — pointermaps, chains, and hardware watches

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two lifecycles share this family. The pointer lifecycle turns a volatile address into a durable fact: `pointermap_snapshot` freezes the target's pointer graph, `pointer_scan` walks maps backwards to chains rooted as {module, base_offset, offsets} — the form that survives a restart — and `pointer_rescan` checks whether those chains still resolve after the target moves. The watchpoint lifecycle is arm → observe → disarm: `watch_set` arms a hardware watchpoint through ptrace debug registers (no software fallback exists), `watch_hits` reads its persisted hit census, `watch_clear` disarms and persists the final census. All six tools are observe-class and default-deny without allow_tools entries; in the eval suite they carry refusal-contract-only coverage (pointermaps, chains, and watch artefacts can only be created by a live seat session), so the contracts are proven and the live success paths are stated from the schemas, not claimed as run-proven. The pre-existing lane skill `ai-mcp-mcp-skill-over-mcp-async-trace-fathom-pointer-chains` carries the seat-side chain-tracing practice; this folded skill is the tool-coverage record and does not duplicate it.

## The workflow — how the family composes

1. **`pointermap_snapshot` first**: it freezes the seat target's pointer graph (every aligned pointer-sized slot whose value lands in a mapped region, plus module spans; protection_filter defaults all_readable because a pointer graph spans read-only data) and returns the ptrmap-<16 hex> id. Record the id verbatim — the prefix is 'ptrmap-', and the 'pmap-' form is refused as malformed.
2. **`pointer_scan`** walks one or more pointermaps backwards from target_address to chains rooted as {module, base_offset, offsets}. All maps must bind the same target binary; with several maps the result is the intersect — a chain must appear in every map — so never re-add a chain from a single-map run to a multi-map result. Bounds: max_depth default 5 (1..16), max_offset default 4096. Cite chains only in rooted form; a raw absolute address is not a chain.
3. **`pointer_rescan`** after a restart (or against a second snapshot): the same chain objects, resolved against a live seat handle or a pointermap id, answered per chain — survives + the address it resolves to now, or not. Chain shape is validated ({module, base_offset, offsets}) before any artefact check, so a malformed chain refuses on its shape. Survival is read from the reply per chain, never presumed from scan-time success.
4. **Watchpoints — `watch_set`** arms one hardware watch: kind write|access only ('read' refuses), size 1/2/4/8 only, and the address must be aligned to the size — all three validations fire before the seat check. It returns the watch-<16 hex> id, the slot, and the mechanism in force: hardware only, no software fallback is armed, and slot exhaustion refuses by name.
5. **`watch_hits`** reads the armed watch's census: per accessing instruction (address + disassembly) exact hit counts with register/stack snapshots per hit; the call persists the census artefact and returns its hash — cite counts with that hash. **`watch_clear`** ends the lifecycle: disarms the one watch, detaches the target when its last watch clears (state that consequence when reporting), and persists the final census. After a clear, hits are read from the final artefact, never presented as live.
6. **Refusal discipline**: a well-formed artefact id with nothing under the state dir refuses invalid_request (the no-artefact contract); a malformed id refuses naming its shape (ptrmap-<16 hex> / watch-<16 hex>); an unrecorded seat handle refuses access_denied. None of these is an empty result.

Chain-tracing practice over the seat lives in the lane skill `ai-mcp-mcp-skill-over-mcp-async-trace-fathom-pointer-chains`; this skill is the per-tool contract record.

## `pointer_rescan`

Re-resolve pointer chains against a live seat target or a second pointermap: reports per chain whether it survives and the address it resolves to now

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `chains` | array | yes | A pointer chain {module, base_offset, offsets} as returned by pointer_scan |
| `target` | string | yes | A seat-session handle (live resolution) or a pointermap id (resolution through the recorded edges) |

Worked example (from the tool's probe/eval fixtures):

```json
pointer_rescan({
  "target": "ptrmap-0000000000000000",
  "chains": [
    {
      "module": "m",
      "base_offset": 0,
      "offsets": [
        0
      ]
    }
  ]
})
```

Suite call args (observe suite, RUN 2026-12-19): a well-formed chain against a pointermap id with no artefact — the call that proves the refusal contract below. The suite also ran the same chain shape against an unrecorded seat handle.

### Output and verification

Per chain: whether it survives and the address it resolves to now, resolved either against a live seat target or through a second pointermap's recorded edges. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Report survival per chain from the reply — a chain that resolved at scan time is not presumed to survive a restart.
- Note which target form resolved the chains (live seat vs pointermap): the two are different evidence.

### Near-miss neighbours — when NOT to use this tool

- **`pointer_scan (this skill)`** — discovers chains by walking pointermaps backwards. Re-resolving known chains is this tool.
- **`pointermap_snapshot (this skill)`** — creates the pointermap artefact. Rescanning chains through one is this tool.

### Failure modes

- A pointermap id with no artefact under the state dir is refused invalid_request (probed).
- A chain object missing its module field is refused invalid_request describing the required {module, base_offset, offsets} shape — chain validation fires before the artefact check (probed).
- A live-seat target with an unrecorded handle is refused access_denied (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). pointer_rescan 3/3 PASS: the no-artefact invalid_request refusal (pointermap form), the malformed-chain refusal firing before the artefact check, and the access_denied refusal for an unrecorded seat handle. REFUSAL-CONTRACT-ONLY coverage: the input artefact can only be created by a live seat session, which the eval sandbox cannot launch, so the suite proves the no-artefact invalid_request refusal and the id/argument validation legs only — the success path over a real artefact is unproven by this suite and is not claimed here.

---
## `pointer_scan`

Find pointer chains to a target address by walking one or more pointermaps backwards; chains root in a module as module + base_offset + offsets (the restart-surviving form); with several pointermaps the result is the intersect — a chain must appear in every map

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `max_depth` | integer | no | Maximum chain length in offsets; default 5 |
| `max_offset` | — | no | Maximum per-hop offset from a pointed-to value; a number or 0x… string; default 4096 |
| `pointermaps` | array | yes | Pointermap ids from pointermap_snapshot; all must bind the same target binary |
| `target_address` | — | yes | The address to find chains to: a number, or a 0x… / decimal string |

Worked example (from the tool's probe/eval fixtures):

```json
pointer_scan({
  "target_address": "0x1000",
  "pointermaps": [
    "ptrmap-0000000000000000"
  ]
})
```

Suite call args (observe suite, RUN 2026-12-19): a well-formed ptrmap id with no artefact under the state dir — the call that proves the refusal contract below.

### Output and verification

Pointer chains to the target address, walked backwards over one or more pointermaps (all must bind the same target binary); each chain roots in a module as {module, base_offset, offsets} — the restart-surviving form. With several pointermaps the result is the intersect: a chain must appear in every map. Bounds: max_depth (default 5, 1..16), max_offset (default 4096). No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Chains are cited in their rooted form (module + base_offset + offsets), never as raw absolute addresses — the rooted form is what survives a restart.
- With several maps, a chain absent from the result was absent from at least one map; do not re-add it from a single-map run.

### Near-miss neighbours — when NOT to use this tool

- **`pointer_rescan (this skill)`** — re-resolves known chains against a live target or a second map. Discovering chains is this tool.
- **`scan_aob (memory-scans skill)`** — searches bytes by pattern. Finding who points at an address is this tool.

### Failure modes

- A well-formed ptrmap id with no artefact under the state dir is refused invalid_request (probed). The id prefix is 'ptrmap-', not 'pmap-' — the pmap- form is refused as malformed (probed).
- A malformed pointermap id is refused invalid_request naming the ptrmap-<16 hex> shape (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). pointer_scan 2/2 PASS: the no-artefact invalid_request refusal for a well-formed ptrmap id, and the malformed-id refusal naming the ptrmap-<16 hex> shape. REFUSAL-CONTRACT-ONLY coverage: the input artefact can only be created by a live seat session, which the eval sandbox cannot launch, so the suite proves the no-artefact invalid_request refusal and the id/argument validation legs only — the success path over a real artefact is unproven by this suite and is not claimed here.

---
## `pointermap_snapshot`

Snapshot a seat target's pointer graph as a deterministic pointermap artefact: every aligned pointer-sized slot whose value lands inside a mapped region, plus the target's module spans; returns the pointermap id and edge/module counts

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `protection_filter` | string (enum: writable, executable, copy_on_write, all_readable) | no | Region filter by protection; default all_readable (a pointer graph spans read-only data too) |
| `target` | string | yes | Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted |

Worked example (from the tool's probe/eval fixtures):

```json
pointermap_snapshot({
  "target": "seat-0000000000000000"
})
```

Suite call args (observe suite, RUN 2026-12-19): an unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

A deterministic pointermap artefact: every aligned pointer-sized slot whose value lands inside a mapped region, plus the target's module spans; returns the pointermap id (ptrmap-<16 hex>) and the edge/module counts. protection_filter defaults to all_readable — a pointer graph spans read-only data too. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Record the returned pointermap id verbatim — pointer_scan and pointer_rescan address the artefact by it.
- Two snapshots of identical target state are the comparison basis for pointer_rescan; note the snapshot's provenance when chains are later resolved through it.

### Near-miss neighbours — when NOT to use this tool

- **`pointer_scan (this skill)`** — walks an existing pointermap for chains. Creating the map is this tool.
- **`session_table (memory-scans skill)`** — records chains and sessions in the session table. The pointer graph artefact itself is this tool.

### Failure modes

- An unrecorded seat handle is refused access_denied (probed); a bare PID is never accepted as a target.

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). pointermap_snapshot 1/1 PASS: the access_denied refusal for an unrecorded seat handle. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

---
## `watch_clear`

Disarm one watchpoint, detach the target when its last watch clears, and persist the final census artefact

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `watch_id` | string | yes | Watch id from watch_set (watch-<16 hex>) |

Worked example (from the tool's probe/eval fixtures):

```json
watch_clear({
  "watch_id": "watch-0000000000000000"
})
```

Suite call args (observe suite, RUN 2026-12-19): a well-formed watch id with no artefact under the state dir — the call that proves the refusal contract below.

### Output and verification

Disarms the one watchpoint, detaches the target when its last watch clears, and persists the final census artefact. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- After clearing, the watchpoint is gone: a later watch_hits on the same id answers from the persisted final census artefact or refuses — do not present post-clear hits as live.
- Clearing the last watch detaches the target; state that consequence when reporting the clear.

### Near-miss neighbours — when NOT to use this tool

- **`watch_hits (this skill)`** — reads the hit census and leaves the watchpoint armed. Disarming is this tool.
- **`watch_set (this skill)`** — arms a watchpoint. Clearing is the reverse act, not a re-arm.

### Failure modes

- A well-formed watch id with no artefact is refused invalid_request (probed) — the clear acts through the persisted census artefact.
- A malformed watch id is refused invalid_request naming the watch-<16 hex> shape (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). watch_clear 2/2 PASS: the no-artefact invalid_request refusal for a well-formed watch id, and the malformed-id refusal naming the watch-<16 hex> shape. REFUSAL-CONTRACT-ONLY coverage: the input artefact can only be created by a live seat session, which the eval sandbox cannot launch, so the suite proves the no-artefact invalid_request refusal and the id/argument validation legs only — the success path over a real artefact is unproven by this suite and is not claimed here.

---
## `watch_hits`

Return one watchpoint's hit census: per accessing instruction (address + disassembly) exact hit counts with register/stack snapshots per hit; persists the census artefact and returns its hash

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `watch_id` | string | yes | Watch id from watch_set (watch-<16 hex>) |

Worked example (from the tool's probe/eval fixtures):

```json
watch_hits({
  "watch_id": "watch-0000000000000000"
})
```

Suite call args (observe suite, RUN 2026-12-19): a well-formed watch id with no artefact under the state dir — the call that proves the refusal contract below.

### Output and verification

One watchpoint's hit census: per accessing instruction (address + disassembly) exact hit counts, with register/stack snapshots per hit; the call persists the census artefact and returns its hash. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Cite hit counts per accessing instruction from the census, with the artefact hash — a hit total without its census hash is not the record.
- An invalid_request answer for a well-formed id proves the no-artefact contract, not zero hits.

### Near-miss neighbours — when NOT to use this tool

- **`watch_set (this skill)`** — arms the watchpoint. Reading its census is this tool.
- **`watch_clear (this skill)`** — disarms the watchpoint and persists the final census. Reading hits without disarming is this tool.

### Failure modes

- A well-formed watch id with no artefact under the state dir is refused invalid_request (probed).
- A malformed watch id is refused invalid_request naming the watch-<16 hex> shape (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). watch_hits 2/2 PASS: the no-artefact invalid_request refusal for a well-formed watch id, and the malformed-id refusal naming the watch-<16 hex> shape. REFUSAL-CONTRACT-ONLY coverage: the input artefact can only be created by a live seat session, which the eval sandbox cannot launch, so the suite proves the no-artefact invalid_request refusal and the id/argument validation legs only — the success path over a real artefact is unproven by this suite and is not claimed here.

---
## `watch_set`

Arm a hardware data watchpoint (kind write|access, size 1/2/4/8, size-aligned address) on a seat target via ptrace debug registers; returns the watch id, the slot, and the mechanism in force (hardware; no software fallback is armed — slot exhaustion refuses by name)

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `address` | — | yes | Watched address: a JSON number or a 0x-prefixed hex string; must be aligned to size |
| `kind` | string (enum: write, access) | yes | — |
| `size` | integer (enum: 1, 2, 4, 8) | yes | — |
| `target` | string | yes | Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted |

Worked example (from the tool's probe/eval fixtures):

```json
watch_set({
  "target": "seat-0000000000000000",
  "address": "0x1000",
  "kind": "write",
  "size": 4
})
```

Suite call args (observe suite, RUN 2026-12-19): a size-aligned address with valid kind/size against an unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

Arms a hardware data watchpoint via ptrace debug registers and returns the watch id (watch-<16 hex>), the slot, and the mechanism in force — hardware only; no software fallback is armed, and slot exhaustion refuses by name. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Record the watch id verbatim — watch_hits and watch_clear address the watchpoint by it.
- The mechanism in force is part of the result: report hardware arming as returned, never assume a software fallback exists.

### Near-miss neighbours — when NOT to use this tool

- **`watch_hits (this skill)`** — reads an armed watchpoint's hit census. Arming is this tool.
- **`scan_new (memory-scans skill)`** — searches memory for values. Watching an address for writes/accesses is this tool.

### Failure modes

- A size-4 watch on a 2-mod-4 address is refused invalid_request: hardware watchpoints must be size-aligned (probed).
- Watch size 3 is refused invalid_request: only 1, 2, 4 or 8 bytes; kind 'read' is refused invalid_request: only 'write' or 'access' (both probed; validation fires before the seat check).
- An unrecorded seat handle is refused access_denied (probed); a bare PID is never accepted.

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). watch_set 4/4 PASS: the access_denied refusal for valid arguments against an unrecorded handle, and the misaligned-address, bad-size, and bad-kind validation refusals. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

## Guardrails

- Preconditions: a seat-session handle for the target and the address to chain from are in hand, and the pointermap the scan walks is the snapshot the task names.
- Forbidden: presenting a chain as restart-surviving before a rescan against a live target or a second map has re-resolved it; clearing or re-arming watchpoints the task did not name; inventing a tool, argument, or schema — call shapes come from the server's live registry.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the pointer and watchpoint acts of record — the deterministic pointermap snapshot, the chains found by backwards scan, rescan re-resolutions, and watchpoint arm, hit and clear records with their exact hit census.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: chains reconcile against the pointermap they were scanned from, and a restart-survival claim reconciles against the rescan result, never the original scan alone.
- Failure output: the tool's refusal verbatim, naming the target it failed on
