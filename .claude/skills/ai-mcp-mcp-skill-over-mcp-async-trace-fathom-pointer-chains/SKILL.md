---
name: ai-mcp-mcp-skill-over-mcp-async-trace-fathom-pointer-chains
description: >-
  Find and maintain pointer chains into a running target
  with fathom's pointer family (pointermap_snapshot /
  pointer_scan / pointer_rescan) over seat-session handles,
  and carry chains between sessions in the
  fathom-session-table/1 artefact (session_table tool):
  the snapshot → scan → rescan workflow that survives a
  target restart, module-relative chain forms, and the
  determinism discipline of pointermap artefacts. Use when
  a lane needs a stable route to a value whose address
  moves every run — a field that must be re-found after
  relaunch, or a chain to hand to the dissect (L3) or
  patch (L6) lanes. Trigger keywords: pointermap_snapshot,
  pointer_scan, pointer_rescan, session_table, pointer
  chain, pointermap, rescan, fathom_pointers.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: qompassai
  content_label: sfw
---

# ai-mcp-mcp-skill-over-mcp-async-trace-fathom-pointer-chains — pointer chains over the seat

The orchestration layer over fathom's pointer family (CE
programme lane L2, landed 2026-12-18, fathom 0.4.0). The
tools are composite; this skill carries the procedure: how
a chain is found, why it survives a restart, and how it is
carried between sessions.

## The seat comes first (design §5, binding)

Every target is a **seat-session handle** (`seat-…`) issued
by the operator for a process running in the isolated
seat; a bare PID is never a target and refuses. Pointer
work observes — the pointer family never writes target
memory (writes belong to the patch lane, L6, through its
own discipline).

## The workflow

1. **Snapshot** — `pointermap_snapshot {target}` records
   the target's pointer graph as a content-derived
   artefact (`ptrmap-…`, format `fathom-pointermap/1`)
   under the state dir's `pointermaps/`. A snapshot of an
   unchanged target reproduces the identical id — snapshot
   twice and compare ids before trusting a scan.
2. **Find the value** — with the scan family
   (`ai-mcp-mcp-skill-over-mcp-async-scan-fathom-memory` skill): narrow to the value's current
   address.
3. **Scan** — `pointer_scan {target_address, pointermaps:
   [id…], max_depth, max_offset}` searches backward from
   the value to module root slots. More than one pointermap
   of the **same run** intersects the chain sets. Chains
   come back as `{module, base_offset, offsets}` —
   module-relative, so they are the restart-surviving form.
4. **After a restart** — snapshot the new run, then
   `pointer_rescan {chains, target}` with the new
   pointermap id (offline) or the new seat handle (live).
   Each chain reports `survives` and its `resolved_address`;
   a chain that no longer resolves names the hop that
   broke. Never carry an absolute address across a restart
   — carry the chain.
5. **Carry the session** — `session_table {op: "write",
   path, target, scan_sessions, pointer_chains}` assembles
   a `fathom-session-table/1` artefact binding the chains
   and scan sessions to the target's identity (exe sha256,
   build-id, pointer size). `op: "read"` re-validates the
   table's integrity hash; `op: "diff"` compares two
   tables section by section — a diff of a re-run against
   the banked table is the regression check, and identical
   inputs reproduce the identical `table_id`.

## Chain semantics

Resolution walks: `p = *(module_base + base_offset)`;
`p = *(p + offsets[i])` for all but the last offset; the
result is `p + offsets[last]`. Depth is the offset count
(1–16). Roots are statics in real file-backed modules —
the kernel's `[stack]`/`[heap]` pseudo-mappings root
nothing, by design: a chain rooted in the stack does not
survive anything.

## Bounds and refusals

- `max_depth` defaults 5 (cap 16); `max_offset` defaults
  4096 (cap 16 MiB); chains per scan cap at 100,000 with
  the truncation named in the result.
- Snapshot edges cap at 4,000,000, named in the snapshot
  facts; a region that fails mid-read is dropped whole and
  counted, never half-trusted.
- Cross-run pointermaps refuse to mix in one scan (a
  pointermap binds its binary's sha256); a scan session
  from a different binary refuses to enter a session table.
- Table writes are confined to the state dir's
  `session-tables/`; paths escaping it refuse.

## Failure modes seen

- **Zero chains at a wide window**: the value's address
  was taken from a different run than the pointermap.
  Snapshot and scan belong to the same run; across runs,
  use rescan.
- **Chains that die on rescan**: the root slot held a
  heap pointer written by code that re-ran differently —
  prefer chains whose intermediate hops stay inside module
  or arena-stable regions; rescan against a live target
  distinguishes a dead chain from a stale map.
- **Decoy routes at wide offsets**: a wide `max_offset`
  admits genuine alternate routes through unrelated
  structures. Tighten the window before doubting the
  engine; exactness claims belong to tight windows.

## Guardrails

- Preconditions: a seat-session handle for the running target is in hand — never a bare PID — and the workflow order is held (snapshot, then scan, then rescan) because a chain's claim rests on that order.
- Forbidden: presenting a chain as stable before the rescan leg has run, or conflating via-core and backing-file stamps where the family distinguishes them; carrying a chain between sessions in anything but the fathom-session-table/1 artefact the skill names; inventing a tool, argument, or schema.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the chain acts of record — the deterministic pointermap snapshot, scanned chains in module-relative form, rescan re-resolutions after a restart, and the session-table artefact carrying chains between sessions.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: a chain's stability claim reconciles against its rescan result; pointermap determinism is verified by re-derivation or hash before a chain built on it is handed on.
- Failure output: the tool's refusal verbatim, naming the target it failed on
