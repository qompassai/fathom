---
name: ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures
description: >-
  Recover the field layout of a structure in a running
  target with fathom's dissect family (dissect_structure /
  dissect_compare) over seat-session handles, and carry
  named structure definitions in the typed structures
  section of the fathom-session-table/1 artefact
  (session_table tool): type probing over instance
  buffers, cross-instance comparison that isolates the
  fields that vary, caller hints that outrank the
  heuristics, and content-derived structure ids. Use when
  a lane knows where a structure lives but not what its
  fields are — the step between finding a value (memscan)
  and naming the whole record around it, or before the
  patch lane (L6) writes through a layout. Trigger
  keywords: dissect_structure, dissect_compare,
  dissect, structure layout, field recovery,
  fathom_dissect.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: qompassai
  content_label: sfw
---

# ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures — structure layout recovery over the seat

The orchestration layer over fathom's dissect family (CE
programme lane L3, landed 2026-12-18, fathom 0.6.0). The
tools are composite; this skill carries the procedure:
how a layout is recovered, what the evidence on each
field means, and where the inference stops.

## The seat comes first (design §5, binding)

Every target is a **seat-session handle** (`seat-…`)
issued by the operator for a process running in the
isolated seat; a bare PID is never a target and refuses.
Dissection observes — the dissect family never writes
target memory (writes belong to the patch lane, L6,
through its own discipline).

## The workflow

1. **One instance** — `dissect_structure {target,
   address, size, name?, compare_address?, guess?}`
   reads the instance's bytes under the seat's Yama
   scope and infers a layout. With `compare_address` a
   second instance joins the inference (the comparison
   is what separates field types that share bytes).
2. **Several instances** — `dissect_compare {target,
   addresses: [2..=16], size, name?, guess?}` dissects
   all instances jointly and reports the shared layout
   plus the comparison: `differing_fields` (offsets) and
   `differing_ranges` (exact byte spans) — the fields
   that vary are the live state; the fields that never
   vary are the structure's constants and identity.
3. **Name what you know** — a `guess` entry
   `{offset, type, size?, name?}` outranks every
   heuristic at its offset. Types: `u8 i8 u16 i16 u32
   i32 u64 i64 f32 f64 pointer bytes unknown` (memscan
   spellings `uint32`, `float`, … are accepted). A guess
   that lands inside a field the walk already consumed,
   names an unknown type, or gives a fixed-width type
   the wrong size refuses by name — guesses are claims,
   and false claims fail loud.
4. **Carry the session** — `session_table {op:
   "write", path, target, structures: […]}` records the
   recovered layout in the table's **structures**
   section, typed since L3 (`DissectedStructure` in
   `fathom_core::session_table`): an unnamed structure's
   name *is* its content-derived id (`struct-<16hex>`
   over size + fields, `DissectedStructure::content_id`),
   so re-dissecting the same layout reproduces the same
   name, and a table diff keys structures by name — same
   name, changed layout is a *changed* entry, never a
   silent duplicate. Two different layouts under one
   name in one write refuse.

## How the inference reads bytes

The walk is deterministic, in this order at each
offset: **caller hint → pointer slot → text run →
numeric → zero run**. Every field carries its evidence
(`value_varies`, `points_into_mapped_region`,
`ascii_pattern`, `float_plausible`, `zero_filled`,
`caller_hint`, …) — the evidence is the audit trail for
the type call, not decoration.

- A pointer slot is an aligned word whose value points
  into a mapped region of the target **in every
  instance**. It is tested before the zero rule because
  a pointer's low bytes are often zero.
- The numeric call takes the widest aligned width whose
  top byte is significant in some instance — with one
  veto: an 8-byte width whose whole-width float decode
  is not confident is rejected when either 4-byte half
  *is* a confident float (the packed `[i32][f32]` pair
  that a widest-first f64 decode would swallow).
- A zero run never crosses the next pointer-aligned
  offset after its start, so padding cannot eat the
  leading zeros of the field that follows it; adjacent
  zero fields coalesce into one `bytes` field.

## Measured accuracy (the planted fixture, 2026-12-18)

The fixture plant is a 64-byte structure of 12 fields
(mixed ints, u64, pointer, f64, f32, text, padding,
a nested pair). Multi-instance compare over three
instances recovers the plant **field-for-field, 12/12**,
and isolates the one differing field (the counter)
exactly. Single-instance dissection recovers **11/12**:
at value 100 the counter narrows to a `u8` plus zero
bytes — a small int is genuinely ambiguous alone, and
the honest cure is a second instance or a hint, not a
cleverer guess. Identical inputs reproduce identical
structures (content-derived ids); the live probe after
the 0.6.0 install reproduced all of it against the
installed binary.

## Bounds and refusals

- `size` caps at 1 MiB (`DISSECT_SIZE_MAX`); fields cap
  at 4,096; instances cap at 16 (`DISSECT_INSTANCES_MAX`).
- An address the seat's scope cannot read refuses; a
  read that comes back short refuses — a layout is never
  inferred from partial bytes.
- Malformed structures refuse at the session-table
  boundary too: overlapping or unordered fields, a
  field ending past the structure size, a fixed-width
  type at the wrong width, a pointer field at the wrong
  width for the target.

## Failure modes seen

- **A float that ate its neighbour**: `[i32][f32]`
  packed at an 8-aligned offset decodes jointly as a
  plausible f64. The 8-byte veto (above) is the cure;
  if a recovered f64 looks suspicious, dissect a second
  instance whose counter differs — variation breaks the
  joint decode.
- **Pointers read as padding**: a pointer to a
  low-arena address has zero high bytes and an f32 like
  1.5 has zero low bytes; rule order (pointer before
  zero) is the cure — if a `bytes` field sits where a
  link should be, check whether its bytes point into a
  mapped region.
- **Single-instance overconfidence**: widths and signed
  types are underdetermined by one instance. Treat a
  single-instance layout as a hypothesis; promote it to
  a named table entry only after a compare or a hint
  confirms the fields that matter.

## Guardrails

- Preconditions: the target is a seat-session handle (`seat-…`) issued by the operator for a process running in the isolated seat, and the instance bytes are readable under the seat's Yama scope.
- Forbidden: targeting a bare PID — a bare PID is never a target and refuses; writing target memory from the dissect family — dissection observes only (writes belong to the patch lane under its own discipline); presenting a heuristic field type as certain where a `guess` or a comparison has not separated it.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the recovered structure layouts: the single-instance layout from dissect_structure and the shared layout plus differing_fields / differing_ranges comparison from dissect_compare.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: layouts reproduce over the same instances; a guess entry outranks heuristics at its offset and is recorded as operator-supplied, not inferred.
- Failure output: the tool's refusal verbatim, naming the target it failed on
