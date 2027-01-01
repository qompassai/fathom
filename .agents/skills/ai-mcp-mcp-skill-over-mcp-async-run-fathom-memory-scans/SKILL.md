---
name: ai-mcp-mcp-skill-over-mcp-async-run-fathom-memory-scans
description: >-
  Run fathom's live-process memory scans over a seat target: wildcard AOB pattern search, typed value scan sessions (open, narrow, page), and the estate session-table artefact that binds a target's scans, chains, structures, watchpoints, and patch records into one deterministic file. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `scan_aob`, `scan_new`, `scan_next`, `scan_results`, `session_table`. Use when a live seat target's memory must be searched by byte pattern or by typed value, a scan session must be narrowed or paged, or a session table must be written, read, or diffed as the record of a seat session's work. Trigger keywords: scan_aob, scan_new, scan_next, scan_results, session_table, AOB pattern, memory scan session, scan-<16 hex>, session table, value scan.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - scan_aob
    - scan_new
    - scan_next
    - scan_results
    - session_table
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom memory scans — AOB patterns, value scan sessions, and the session table

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The scan family works a live process through a seat-session handle — never a bare PID. Two search shapes live here: `scan_aob` finds bytes by wildcard pattern in one call, while the value-scan trio is a session lifecycle (`scan_new` opens and persists a session, `scan_next` narrows it by re-reading hits live, `scan_results` pages the survivors). `session_table` is the family's record: the deterministic artefact everything else in the observe pack writes into. Honesty rule for the whole family: every tool here is observe-class and default-deny without an allow_tools entry, and in the eval suite these tools carry refusal-contract-only coverage (no live seat target exists in the sandbox) — the contracts are proven, the live success paths are stated from the schemas and are not claimed as run-proven. The pre-existing lane skill `ai-mcp-mcp-skill-over-mcp-async-scan-fathom-memory` is a different artefact (seat-side memory-scanning practice); this folded skill is the tool-coverage record and cross-references it rather than duplicating it.

## The workflow — how the family composes

1. **Seat handle first.** Every tool here takes the seat-session handle (seat-<16 hex>) issued by the seat harness, or an artefact id a sibling call minted. A bare PID is refused invalid_request ('never a bare PID'); an unrecorded handle is refused access_denied. Neither refusal is a scan result — do not report 'no hits' from either.
2. **Pattern or value?** A byte signature (known bytes with unknown nibbles) is `scan_aob` in one call — pattern syntax is validated before the seat check, so a non-hex nibble refuses on the pattern, not the target; use unique=true when the analysis needs exactly one site and treat its error as the answer when hits are zero or many. A typed value (a counter, a health value) starts the session lifecycle at step 3.
3. **`scan_new` opens the session**: value_type (u8..f64 plus aliases), scan_option (exact / between / bigger_than / smaller_than / unknown_initial; between requires range), protection_filter (default writable). It persists a deterministic session artefact and returns the session id + first hit count. Record the id verbatim — it is the only handle the next steps accept, and its shape (scan-<16 hex>) is validated before any artefact lookup.
4. **Narrow with `scan_next`** after the target's state changes: differential options (increased / decreased / increased_by / decreased_by / changed / unchanged) compare against the values the session last read; fresh value filters re-match. The surviving count replaces the population for citation — always quote the latest count.
5. **Page with `scan_results`** (offset / count, count capped by the results-page bound): values are re-read live, and a null value means the address no longer reads — report it as unreadable, never as 0 and never as a stale earlier value.
6. **`session_table` is the exit record**: op write binds the seat target's identity and embeds the session's scan sessions, pointer chains, structures, watchpoints, and patch records in one deterministic file under the state dir; op read returns a table (a non-table file refuses artifact_integrity_mismatch — integrity, not parse-and-guess); op diff of two tables over identical target state is empty, and an empty diff is evidence only when both tables bind the same target identity. Read a written table back before citing it.

Seat-side scanning practice (harness discipline, watchpoint/scan interplay) lives in the lane skill `ai-mcp-mcp-skill-over-mcp-async-scan-fathom-memory`; this skill is the per-tool contract record for the five verbs above.

## `scan_aob`

Scan a seat target for a wildcard byte pattern (hex tokens, ? per nibble), optionally confined to one module or one address region; with unique=true the call errors unless exactly one hit exists

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `module` | string | no | Only scan regions backed by this module file name |
| `pattern` | string | yes | Hex byte tokens separated by spaces, ? as a nibble wildcard (e.g. '48 8B ?? ?? 05'), or one contiguous even-length hex string |
| `region` | string | no | Only scan regions intersecting this range, as 0xSTART-0xEND |
| `target` | string | yes | Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted |
| `unique` | boolean | no | Error unless exactly one hit exists; default false |

Worked example (from the tool's probe/eval fixtures):

```json
scan_aob({
  "target": "seat-0000000000000000",
  "pattern": "48 8B ?? 05"
})
```

Suite call args (observe suite, RUN 2026-12-19): a well-formed wildcard pattern against a well-formed but unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

On a live seat target: the hit addresses matching the pattern (hex tokens, ? as a nibble wildcard), optionally confined to one module or one 0xSTART-0xEND region; with unique=true the call errors unless exactly one hit exists. No outputSchema is published on the wire; the success shape is per the live tool description. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Cite hits as addresses from the reply only — a pattern is not evidence of a hit.
- With unique=true, treat the exactly-one-hit error as a result (zero or several hits), not a tool failure.
- An access_denied answer for an unrecorded handle proves the seat contract, not that the pattern matched nothing.

### Near-miss neighbours — when NOT to use this tool

- **`scan_new (this skill)`** — value scans over typed widths with scan options. Byte-pattern search is this tool; value search is that one.
- **`pointer_scan (pointer-scans skill)`** — finds pointer chains to an address by walking pointermaps. A raw byte-pattern hunt is this tool.

### Failure modes

- A pattern with non-hex nibbles is refused invalid_request naming the pattern defect ('AOB pattern 'ZZ ZZ' is invalid: non-hex nibble') — pattern validation fires before the seat check (probed).
- An unrecorded seat handle is refused access_denied (probed); a bare PID is never accepted as a target.

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). scan_aob 2/2 PASS: the access_denied refusal for a well-formed pattern against an unrecorded seat handle, and the invalid-pattern refusal firing before the seat check. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

---
## `scan_new`

Open a memory scan session over a seat target: first scan (exact, between, bigger_than, smaller_than, unknown_initial) over the target's mapped regions, persisted as a deterministic session artefact; returns the session id and hit count

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `protection_filter` | string (enum: writable, executable, copy_on_write, all_readable) | no | Region filter by protection; default writable |
| `range` | object | no | Inclusive bounds for the between option |
| `scan_option` | string (enum: exact, between, bigger_than, smaller_than, unknown_initial) | yes | — |
| `target` | string | yes | Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted |
| `value` | — | no | The value to match (exact / bigger_than / smaller_than); a number, or a decimal string for 64-bit magnitudes |
| `value_type` | string (enum: u8, i8, u16, i16, u32, i32, u64, i64, f32, f64) | yes | Value width/type to scan for (aliases byte, word, dword, qword, float, double accepted) |

Worked example (from the tool's probe/eval fixtures):

```json
scan_new({
  "target": "seat-0000000000000000",
  "value_type": "u32",
  "scan_option": "exact",
  "value": 42
})
```

Suite call args (observe suite, RUN 2026-12-19): valid scan arguments against an unrecorded seat handle — the call that proves the refusal contract below.

### Output and verification

Opens a scan session over the seat target's mapped regions (protection_filter, default writable) and returns the session id (scan-<16 hex>) and the hit count; the session is persisted as a deterministic artefact under the state dir for scan_next / scan_results. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Record the returned session id verbatim — scan_next and scan_results address the session by it, and a malformed id is refused by shape.
- The hit count is the first-scan population; later narrowing is scan_next's count, never a re-quote of this one.
- An access_denied answer for an unrecorded handle proves the seat contract, not an empty result set.

### Near-miss neighbours — when NOT to use this tool

- **`scan_next (this skill)`** — filters an existing session's hits by re-reading them live. Opening the session is this tool.
- **`scan_aob (this skill)`** — byte-pattern search. Typed value search with scan options is this tool.

### Failure modes

- A bare PID target is refused invalid_request ('never a bare PID', probed).
- An unsupported value_type is refused invalid_request listing the supported widths (u8..f64 and aliases) — validation fires before the seat check (probed).
- scan_option 'between' without a range is refused invalid_request: "argument 'range' is required for the between scan option" (probed).
- An unrecorded seat handle is refused access_denied (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). scan_new 4/4 PASS: the access_denied refusal for valid arguments against an unrecorded handle, the bare-PID refusal, the unsupported value_type refusal, and the between-without-range refusal. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

---
## `scan_next`

Filter a scan session's hits by re-reading them live: differential options (increased, decreased, increased_by, decreased_by, changed, unchanged) or a fresh value filter (exact, between, bigger_than, smaller_than); returns the surviving hit count

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `range` | object | no | Inclusive bounds for the between option |
| `scan_option` | string (enum: exact, between, bigger_than, smaller_than, increased, increased_by, decreased, decreased_by, changed, unchanged) | yes | — |
| `session` | string | yes | Scan-session id from scan_new (scan-<16 hex>) |
| `value` | — | no | Match value (exact / bigger_than / smaller_than) or the delta (increased_by / decreased_by) |

Worked example (from the tool's probe/eval fixtures):

```json
scan_next({
  "session": "scan-0000000000000000",
  "scan_option": "exact",
  "value": 42
})
```

Suite call args (observe suite, RUN 2026-12-19): a well-formed scan-session id with no artefact under the state dir — the call that proves the refusal contract below.

### Output and verification

Filters the named session's hits by re-reading them live from the seat target — differential options (increased, decreased, increased_by, decreased_by, changed, unchanged) or a fresh value filter (exact, between, bigger_than, smaller_than) — and returns the surviving hit count. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- The surviving count replaces the session's population for citation purposes; quote the latest count, not the first scan's.
- Differential options compare against the values the session last read — they are meaningless for a session that was never read; check the session's provenance before trusting a differential result.
- An invalid_request answer for a well-formed id proves the no-artefact contract, not zero surviving hits.

### Near-miss neighbours — when NOT to use this tool

- **`scan_new (this skill)`** — opens a session with a first scan. Narrowing an existing session is this tool.
- **`scan_results (this skill)`** — pages the session's (address, value) pairs without filtering. Filtering is this tool.

### Failure modes

- A well-formed session id with no artefact under the state dir is refused invalid_request (probed) — the session artefact is the only handle; there is no in-memory fallback.
- A malformed session id is refused invalid_request naming the scan-<16 hex> shape (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). scan_next 2/2 PASS: the no-artefact invalid_request refusal for a well-formed session id, and the malformed-id refusal naming the scan-<16 hex> shape. REFUSAL-CONTRACT-ONLY coverage: the input artefact can only be created by a live seat session, which the eval sandbox cannot launch, so the suite proves the no-artefact invalid_request refusal and the id/argument validation legs only — the success path over a real artefact is unproven by this suite and is not claimed here.

---
## `scan_results`

Page (address, current value) pairs from a scan session; values are re-read live from the seat target (null when an address no longer reads)

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `count` | integer | no | Page size; capped by the results-page bound |
| `offset` | integer | no | First hit index to return; default 0 |
| `session` | string | yes | Scan-session id from scan_new (scan-<16 hex>) |

Worked example (from the tool's probe/eval fixtures):

```json
scan_results({
  "session": "scan-0000000000000000"
})
```

Suite call args (observe suite, RUN 2026-12-19): a well-formed scan-session id with no artefact under the state dir — the call that proves the refusal contract below.

### Output and verification

One page of (address, current value) pairs from the named session (offset / count, count capped by the results-page bound); values are re-read live from the seat target and are null when an address no longer reads. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- A null value means the address no longer reads — report it as unreadable, never as the value 0 or as the value from an earlier page.
- Page with offset/count until the page comes back short; a single page is not the session's population.

### Near-miss neighbours — when NOT to use this tool

- **`scan_next (this skill)`** — filters the session's hits. Reading the current pairs without filtering is this tool.
- **`session_table (this skill)`** — the estate session-table artefact that embeds scan sessions whole. Paging one session's live pairs is this tool.

### Failure modes

- A well-formed session id with no artefact under the state dir is refused invalid_request (probed).
- A malformed session id is refused invalid_request naming the scan-<16 hex> shape (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). scan_results 2/2 PASS: the no-artefact invalid_request refusal for a well-formed session id, and the malformed-id refusal naming the scan-<16 hex> shape. REFUSAL-CONTRACT-ONLY coverage: the input artefact can only be created by a live seat session, which the eval sandbox cannot launch, so the suite proves the no-artefact invalid_request refusal and the id/argument validation legs only — the success path over a real artefact is unproven by this suite and is not claimed here.

---
## `session_table`

Write, read, or diff the estate session-table artefact (target identity + scan sessions + pointer chains + structures + watchpoints + patch records in one deterministic file). Write binds a seat target and stays under the state dir; diff of two runs over identical target state is empty

- Provider: `process` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `op` | string (enum: write, read, diff) | yes | — |
| `other_path` | string | no | The second table file (diff only) |
| `patch_records` | array | no | Patch records to record (write only) |
| `path` | string | yes | The table file: for write, a name under the state dir's session-tables/ or an absolute path under the state dir; for read/diff, the path to read |
| `pointer_chains` | array | no | Pointer chains to record (write only) |
| `scan_sessions` | array | no | Scan-session ids to embed in full (write only); each must bind the same target binary |
| `structures` | array | no | Dissected-structure entries to record (write only); each a typed structure {name, size, fields} as returned by dissect_structure / dissect_compare |
| `target` | string | no | Seat-session handle whose target identity the table binds (write only) |
| `watchpoints` | array | no | Watchpoint-census entries to record (write only) |

Worked example (from the tool's probe/eval fixtures):

```json
session_table({
  "op": "read",
  "path": "<session-table path>"
})
```

Suite call args (observe suite, RUN 2026-12-19) used op read on a missing @state path and op write with path 'eval-table' against an unrecorded seat handle; the read form above is the minimal schema-valid call (op + path are the only required arguments).

### Output and verification

The estate session-table artefact verb: write binds a seat target's identity and records scan sessions, pointer chains, structures, watchpoints, and patch records in one deterministic file under the state dir; read returns a table; diff of two tables over identical target state is empty. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- A diff is evidence only when both tables bind the same target identity — check the binding before reading an empty diff as 'nothing changed'.
- Write stays under the state dir; a path outside it is not a table location, whatever the caller intended.
- Read a table back after writing it before citing its contents — the write call is not the artefact.

### Near-miss neighbours — when NOT to use this tool

- **`scan_results (this skill)`** — pages one live scan session's pairs. The cross-session deterministic record is this tool.
- **`export_evidence_bundle (prove-with-fathom, core)`** — seals evidence envelopes into a verifiable bundle. The session's own working record is this tool — a table is not evidence packaging.

### Failure modes

- Read of a missing path is refused invalid_request naming the path and the OS error ('cannot read session table <path> (No such file or directory (os error 2))', probed).
- Write against an unrecorded seat handle is refused access_denied and no table is written (probed).
- An unknown op is refused invalid_request listing the three valid ops (write, read, diff); write without a target is refused invalid_request (both probed).
- Reading a file that is not a session table is refused artifact_integrity_mismatch naming the missing 'format' field — an integrity refusal, not a parse-and-guess (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). session_table 5/5 PASS: the missing-path read refusal, the write refusal against an unrecorded seat handle (nothing written), the unknown-op and write-without-target validation refusals, and the malformed-table integrity refusal. The write/read/diff success paths over a live seat target are NOT proven by this suite. REFUSAL-CONTRACT-ONLY coverage: no live seat target exists in the eval sandbox (seat handles are issued by the external seat harness, which the runner cannot launch), so the suite proves the fail-closed refusal contract and the argument-validation legs only — the live-target success path is unproven by this suite and is not claimed here.

## Guardrails

- Preconditions: a seat-session handle issued for the target is in hand — never a bare PID — and the scan shape (byte pattern versus typed value) matches the question asked.
- Forbidden: reporting 'no hits' from an access_denied or invalid_request refusal — neither refusal is a scan result; reporting a null re-read value as 0 or as a stale earlier value; inventing a tool, argument, or schema — call shapes come from the server's live registry.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the scan acts of record — AOB hit addresses, the value-scan session artefact and its narrowed counts, paged results re-read live, and the session_table exit record binding the seat session's scans, chains, structures, watchpoints and patch records.
- Homes: the session-table artefact lands under the server's state dir as the skill states; readings land in the calling lane's record home.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: a written session table is read back before it is cited, and an op diff cited as empty evidence only when both tables bind the same target identity; the latest narrowed count is the count quoted.
- Failure output: the tool's refusal verbatim, naming the target it failed on
