---
name: ai-mcp-mcp-skill-over-mcp-async-scan-fathom-memory
description: >-
  Run memory scans against a running target with fathom's
  scan family (scan_new / scan_next / scan_results / scan_aob)
  over seat-session handles: first-scan type selection,
  unknown-value workflows, differential narrowing, AOB
  signature scans, and the session discipline that keeps a
  scan resumable and its artefact deterministic. Use when a
  lane needs a runtime value census — finding the address of
  a value that changes, identifying an unknown field by how
  it moves, or locating a byte signature in a live process.
  Trigger keywords: scan_new, scan_next, scan_results,
  scan_aob, seat session, memory scan, unknown initial value,
  increased by, AOB, fathom_memscan.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: qompassai
  content_label: sfw
---

# ai-mcp-mcp-skill-over-mcp-async-scan-fathom-memory — memory scanning over the seat

The orchestration layer over fathom's scan family (CE
programme lane L1, landed 2026-12-18, fathom 0.3.0). The
tools are composite; this skill carries the procedure:
which scan to open, how to narrow it, and the discipline
that keeps sessions honest.

## The seat comes first (design §5, binding)

Runtime tools never take a bare PID. A target enters the
seat when the operator issues a handle:

```
fathom seat issue --pid <pid> --seat-root <dir> --purpose "<the named gap>"
```

Issuance binds the process instance (PID + kernel start
ticks, so a recycled PID never matches), the binary's
canonical path under the seat root, and its SHA-256.
Every scan call re-validates all of it and refuses on any
divergence — dead process, swapped binary, forged record,
target outside the seat root. Corpus binaries run only in
the isolated seat, only for named gaps; the `--purpose`
is that naming, and it travels with the handle.

Posture requirements of the seat itself:

- The scanning process must be able to ptrace-read the
  target. Primo runs Yama scope 1: the reader must be an
  ancestor of the target (the seat supervisor launches
  targets under the server), or the supervisor grants
  `PR_SET_PTRACER`. A refusal that says "the seat must run
  with ptrace access" is this, not a scan failure.
- Scan tools are observe-class: the operator config must
  name `scan_new`, `scan_next`, `scan_results`, `scan_aob`
  in allow_tools (the primo live config does, since
  2026-12-18). Profile: the family is provider `process`,
  served by `--profile observe` and by `full`.

## The four tools

| Tool | Shape | Returns |
|---|---|---|
| `scan_new` | `{target: seat handle, value_type, scan_option, value?, range?, protection_filter?}` | session id + hit count + artefact hash |
| `scan_next` | `{session, scan_option, value?, range?}` | surviving hit count |
| `scan_results` | `{session, offset, count}` | paged (address, current value) pairs, re-read live |
| `scan_aob` | `{target: seat handle, pattern, module?, region?, unique?}` | address list |

Value types: `u8 i8 u16 i16 u32 i32 u64 i64 f32 f64`
(aliases `byte word dword qword float double`). Scan step
is the value width, addresses aligned to it — the
fast-scan discipline. For a 64-bit value a JSON caller
cannot carry exactly, pass `value` as a decimal string.

## Scan-type selection matrix

What you know decides the first scan; the differential
filters do the narrowing. Never open with a guess you
could have derived.

| Situation | First scan | Then |
|---|---|---|
| Exact current value known (health = 100) | `exact` | act on the value (below) |
| Value known to be in a band (ammo 7–9) | `between {min,max}` | narrow with `exact` when it settles |
| Only a bound known (score > 5000) | bigger_than / smaller_than | `exact` once readable in-game |
| Value unknown, display is derived (bar, encrypted, scaled) | unknown_initial | differential chain (below) |
| A byte signature, not a value | `scan_aob` | — |

Protection filter: default `writable` (data lives there).
Use `executable` for code-resident constants, copy_on_write
for private writable pages only, all_readable only when
the first three miss — it is the slowest and noisiest.

## The narrowing discipline (known value)

1. `scan_new exact` — expect hits in the hundreds for a
   common value; that is normal, not a failure.
2. Change the value in the target (spend, heal, score).
3. `scan_next exact` with the new value. Repeat 2–3 until
   the hit count is small (< 10). Each step re-reads every
   surviving hit live; hits whose pages vanished are
   dropped and counted as hits_vanished in the result —
   a nonzero count after a scene change is expected.
4. Confirm with `scan_results`: the right address's value
   tracks the target's display exactly across one more
   change. An address that merely correlated once is not
   identified.

## Unknown-value workflows

When the value itself is not directly known:

1. `scan_new unknown_initial` (records every aligned slot
   in the filtered regions — the hit list is large by
   design; the artefact carries it, not your context).
2. Provoke one change and filter by its *direction*:
   `increased` / `decreased`; if the amount is known
   (took exactly 25 damage), increased_by /
   decreased_by with that delta is far stronger.
3. Provoke nothing and filter `unchanged` — this is the
   cheapest powerful filter: idle a few seconds, scan
   `unchanged`, and most coincidental movers die.
4. Alternate changed/unchanged provocation pairs until
   the count is workable, then switch to the known-value
   discipline once a candidate's value reads sensibly in
   `scan_results`.
5. Encoded values (×8 health, float-scaled bars): scan
   the *displayed* transform, not the display — if health
   100 shows as a full bar of width 237 px, the stored
   value is likely 100, 100.0, or a fraction; try `exact`
   on each representation before falling back to
   unknown_initial.

## AOB scans

- Patterns are hex tokens with `?` per nibble
  (`"48 8B ?? ?? 05"`), or one contiguous hex string.
  Wildcard the bytes that relocation or versioning moves
  (call targets, RIP-relative displacements); keep the
  opcode skeleton exact.
- Confine before you widen: `module` (the mapping's file
  name) or `region` (`0xSTART-0xEND`) cut both time and
  false hits.
- `unique: true` when the caller will act on the address:
  it errors unless exactly one hit exists. Acting on
  hit [0] of an uncounted list is how patches land on the
  wrong function.

## Session discipline

- Sessions persist as deterministic artefacts
  (`fathom-scan-session/1`) under the state dir's
  `scan-sessions/`: target identity, every step, the hit
  list. Identical target state reproduces the identical
  artefact hash — cite the hash when a finding depends on
  a scan, and re-run to the same hash to prove the state
  did not move.
- A session is bound to its seat session and target
  instance. Restart the target and you restart the scan —
  the handle refuses the recycled PID, by design. (Finding
  the address *again* after a restart is the pointer
  family's job, the pointer-family skill that lands with lane L2.)
- Page `scan_results` (≤ 10 000 per call); never try to
  pull an unknown_initial hit list into context — narrow
  first.
- A scan whose evidence reports partial coverage (regions
  unreadable mid-scan) is a *smaller* claim, not a failed
  one: name the skipped-region count when you cite it.

## Failure reading

- access_denied + "outside seat root" / "PID was
  recycled" / "binary changed" — the seat spine refusing;
  re-issue the handle against the live target, do not
  retry the scan.
- target_unavailable — the process is gone; relaunch in
  the seat and start a fresh session.
- invalid_request on `value` — the value does not fit
  the declared value_type (or is NaN/infinite); fix the
  type before widening the scan.
- Zero hits on `exact` for a value you can see — wrong
  representation (see encoded values, above) or wrong
  protection filter; change one variable at a time.

## Guardrails

- Preconditions: a seat-session handle for the running target is in hand — never a bare PID — and the scan type (known value, unknown value, or AOB signature) is chosen from the selection matrix before the first scan opens.
- Forbidden: reporting a refusal (access_denied, invalid_request) as an empty scan result; breaking session discipline so a scan cannot resume — the session artefact is the record, and a scan whose artefact is lost is re-opened as a new act, never reconstructed from memory; inventing a tool, argument, or schema.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the scan readings of record — first-scan results by chosen type, differential narrowing counts, AOB hit addresses, and the deterministic session artefact that keeps the scan resumable.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: narrowing claims quote the latest session count, and a resumed scan reconciles against its persisted session artefact before any new narrowing is reported.
- Failure output: the tool's refusal verbatim, naming the target it failed on
