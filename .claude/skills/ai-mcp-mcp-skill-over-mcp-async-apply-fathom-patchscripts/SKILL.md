---
name: ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts
description: >-
  Author and apply estate patch scripts with fathom's
  patch family (patch_check / patch_apply) over
  seat-session handles: an inspectable-data script
  format (fathom-patch-script/1) binding named byte
  patches to sites resolved by AOB pattern, module
  offset, or pointer chain, with asserted original
  bytes; a dry-run check that writes nothing; an
  all-or-nothing enable; and a disable that restores
  the enable record's captured originals from the
  session table, byte-exact by construction. Use when
  a lane needs CE's AA-script act — change a running
  seat target's bytes and later put them back exactly
  — under the seat's named-gap authorisation. Trigger
  keywords: patch_check, patch_apply, patch script,
  fathom-patch-script, AOB patch, enable, disable,
  byte patch, fathom_patch.
allowed-tools: Read Grep Glob Bash Write Edit
compatibility: Requires a fathom seat session over the named target (the seat comes first, §'The seat comes first') and the calling lane's named-gap authorization for the target.
metadata:
  origin_lane: qompassai
  content_label: sfw
---

# ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts — scripted patching over the seat

The orchestration layer over fathom's patch family
(CE programme lane L6, landed 2026-12-18, fathom
0.8.0). This is the one family that **writes** target
memory, so the skill carries the authoring discipline
as much as the procedure: a patch is authored from
evidence, checked dry, applied whole, and reverted
from the record — never from memory, never by hand.

## The seat comes first (design §5, binding)

Every target is a **seat-session handle** (`seat-…`)
issued for a named gap; a bare PID refuses. The seat
session's **purpose is the authorisation**: every
patch record the apply writes into the session table
carries it, so the table itself shows who authorised
the write and for what gap. If the work has no named
gap, it has no patch — get the session issued for the
gap first.

## The script is data (fathom-patch-script/1)

```json
{
  "format": "fathom-patch-script/1",
  "name": "freeze-hud-timers",
  "patches": [
    {"name": "timer-nop",
     "site": {"kind": "aob", "pattern": "F3 0F 11 45 ?? 8B",
              "module": "game.exe", "offset": 0},
     "expect": "f30f1145ec",
     "write":  "9090909090"},
    {"name": "flag-off",
     "site": {"kind": "pointer_chain",
              "chain": {"module": "game.exe",
                        "base_offset": 812340,
                        "offsets": [16, 4]}},
     "expect": "01", "write": "00"}
  ]
}
```

- `expect` and `write` are hex byte strings (spaced
  or contiguous, any case) of **equal length** — a
  patch never shifts the target's layout, and the
  parser refuses a mismatch by name. `expect` is the
  original-byte assert: an enable proceeds only while
  the site still holds exactly those bytes.
- Sites resolve three ways, all from the earlier
  families' machinery: `aob` (the scan family's
  wildcard pattern; must resolve to **exactly one**
  hit, optionally confined to a module, plus a signed
  offset), `module_offset` (a mapped module's load
  base + offset; the result must land inside that
  module's mappings), `pointer_chain` (an L2 chain
  resolved live — the restart-surviving form, so a
  script survives the target relaunching).
- The script's id (`patch-<16hex>`) is
  content-derived over its parsed canonical form:
  key order, hex case, and spacing never change
  identity, so the session table's records key on the
  script the operator actually means.
- There is deliberately **nothing else**: no
  allocation, no code caves, no symbol registration,
  no conditional logic. CE's AA surface beyond the
  symmetric byte patch was REFERENCE/REJECT in the
  census; behaviour changes belong in the clean-room
  build, not in a runtime patch.

## The workflow

1. **Find the site from evidence.** AOB scans
   (`scan_aob`) for code sites, `mono_resolve` for a
   managed method's native address, `dissect_*` for
   field layout, pointer chains from the pointer
   family for data that moves. Read the original
   bytes at the site (scan results / dissect) — the
   `expect` in the script is copied from a live read,
   never typed from a listing of another build.
2. **Author the script** with one named patch per
   intent. Names are identities the records key on;
   a patch that needs two sites is two patches.
3. **Check dry** — `patch_check {target, script}`
   parses, resolves every site, and verifies every
   assert, reporting per patch (address, expect_match,
   named failure). It writes nothing anywhere. Fix
   every failure here; a check that is not fully
   `ok: true` is not ready to apply.
4. **Apply enable** — `patch_apply {target, script,
   mode: "enable", path}` where `path` names the
   session table for this RE session (created bound
   to the target when absent). Enable is
   **all-or-nothing**: resolve + assert all sites,
   then write all, then re-read verify all; any
   failure rolls back from the captured originals and
   nothing is recorded. Success appends a
   `fathom-patch-record/1` (seq, script id, seat
   session, authorisation, per-site address +
   original + written bytes) to the table.
5. **Observe the effect** through the read families
   (the patched behaviour is verified like any other
   target state — scans, dissect, watchpoints).
6. **Apply disable** — `patch_apply {…, mode:
   "disable", path}` with the same script and table.
   Disable trusts the **record**, not the script: it
   finds the open enable record for the script id,
   checks the presented script names exactly the
   recorded patches, verifies the live bytes still
   equal the recorded written bytes at every site,
   then restores the recorded originals and appends
   the inverse record (`reverts_seq` naming the
   enable it reverts). The cycle can repeat: enable
   again after a clean disable is a fresh record.

## Refusals and what they mean

- **Assert failed at check or enable** — the site
  does not hold the expected originals: wrong build,
  wrong site, or the target already changed. Re-derive
  the site from evidence (step 1); never edit
  `expect` to match whatever is there without
  understanding why it differs.
- **AOB found 0 / N hits** — the pattern is stale or
  under-determined. Lengthen it, confine it to the
  module, or move to a pointer chain. The tool
  refuses to pick among hits, always.
- **Already applied (RevisionConflict)** — an open
  enable record exists for this script in this
  table. Disable it first; there is no force flag,
  by design.
- **Disable state conflict (RevisionConflict)** —
  the live bytes no longer equal what the enable
  wrote: the target changed underneath (the game
  itself, another patch, a restart that kept the
  PID binding impossible — the seat spine refuses
  recycled PIDs separately). The disable writes
  nothing; forcing the recorded originals over
  someone else's change would corrupt the very
  state the record exists to protect. Resolve by
  inspecting the site, not by overriding.
- **Table bound to a different target** — the
  session table names another binary's hash. Patch
  records never migrate across builds; start the
  table for this build and let `session_table diff`
  carry the update report.
- **Path escapes the artefact home** — table writes
  stay under the state dir; a `../` path refuses.

## Measured (the planted fixture, 2026-12-18)

The gate fixture (`fathom-patch-fixture`) plants
three site kinds: a 16-byte writable data site, an
8-byte read-only-mapping site, and an 8-byte heap
site two pointer hops from a static root. Over the
seat, for each kind: check resolves to the planted
address, enable lands the written bytes, disable
restores the originals, and a 64-byte window around
the data site hashes identically before the cycle
and after it (byte-exactness is measured on the
neighbourhood, not just the patched bytes). The
adversarial battery: an assert failure on the second
of two patches leaves the first patch's site
untouched and creates no table; an AOB near-miss
(one byte off the planted pattern) fails closed; a
disable with no open enable, a double enable, and a
second disable all refuse as RevisionConflicts; an
external write to a patched byte makes disable
refuse and leaves the foreign byte in place, and
restoring the recorded byte by hand lets the same
disable then land byte-exactly. The records land in
the table with the seat purpose as their
authorisation, seq 1/2, the disable naming
`reverts_seq: 1` and stating the inverse transition.

## Bounds

- 256 patches per script; 4,096 bytes per patch;
  1 MiB of script text per call — all refused at
  parse, never truncated.
- A disable whose restore fails mid-way reports
  which site failed and appends no record, so the
  same disable can be re-run to finish the revert;
  sites already restored stay restored (they hold
  the recorded originals, which is the goal state).

## Guardrails

- Preconditions: the seat session is live over the named target, the script is fathom-patch-script/1 data with asserted original bytes, and patch_check (the dry run that writes nothing) has passed before any enable.
- Forbidden: enabling a patch whose dry run failed or whose asserted originals do not match; a patch format that is code instead of inspectable data; leaving an enable in place past the task that named it.
- Stop conditions: any site resolves ambiguously (AOB pattern, module offset, pointer chain), or the seat target is not the target the authorization names — stop before any byte changes.
- Owner-escalation acts: patching a target outside the calling lane's named-gap authorization, and any persistent (non-session) byte change, stay Owner acts.

## Outputs

- Artefacts: the patch script (fathom-patch-script/1), its dry-run check result, and the enable record whose captured originals the disable restores.
- Homes: the calling lane's record home for the script; the enable state lives in the fathom session table only.
- Formats: fathom-patch-script/1 — named byte patches bound to AOB / module-offset / pointer-chain sites with asserted original bytes.
- Verification: patch_check writes nothing and asserts every site's originals; disable restores the captured originals byte-exact, proved by read-back.
- Failure output: the refusal verbatim (site, assertion, or authorization), with no bytes changed.
