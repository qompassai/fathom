---
name: ai-mcp-mcp-skill-over-mcp-async-run-fathom-dynamic-census
description: >-
  Run fathom's dynamic census over a core file: the scripted plain-gdb
  lane (dyn_census.py driver + fathom-dyn.sh wrapper on primo) that
  censuses a core's regions and searches declared patterns, emitting
  fathom-dyn-census 1 JSON where NT_FILE is the mapping truth and
  PT_LOAD is the content truth, elided regions are first-class, and
  every hit is stamped via core or backing-file. Also covers the
  live route: the watchpoint family (watch_set / watch_hits /
  watch_clear) over a seat session, via the fathom_watch_agent
  ptrace helper. Use when a core file needs a dynamic census for
  fathom RE work, when setting up or re-running the fathom-dyn
  gate battery, when a live target's address accesses need
  censusing, or when asked about launch/attach routes for a title
  (those are refusals without a per-title Owner execution ruling).
  Trigger keywords: fathom-dyn, dynamic census, dyn_census.py, core
  file census, NT_FILE, PT_LOAD, elided region, FATHOMDYN-ENV,
  FATHOMDYN-RULING, ptrace_scope, gcore, watch_set.
compatibility: Requires primo with the fathom-dyn lane installed (dyn_census.py driver and fathom-dyn.sh wrapper), plain gdb, and a core file or seat session the task names.
metadata:
  evidence:
    strength: self-reported
    supporting-families: 0
    maturity: unrated
  origin_lane: qompass
  content_label: sfw
---

# Fathom Dynamic Census — the core-first gdb lane

Fathom's extraction surface is entirely static; this lane is its
one dynamic instrument, built and gated as the fathom-dyn pilot
(2026-12-01). It is a scripted pipeline plus this skill — honestly
not-MCP, no fathom repo code — following the IL2CPP rung's
precedent: a debugger session is stateful, long, and
authorization-gated, none of which fits an MCP tool call.

Sources of record, read before running anything:
`~/workspace/gef-fathom-20261201/PILOT-RECORD.md` (what shipped,
its gates, its remainders) and
`~/workspace/gef-fathom-20261201/DETERMINATION.md` (why plain gdb,
the authorization matrix, the environment landmines). Where this
skill and those records disagree, the records win.

## Home and shape (primo)

`~/.local/share/pax/fathom-dyn-20261201/`

- `fathom-dyn.sh` — the wrapper: env-discipline layer 1, hashes
  the driver, invokes `gdb -nx -batch`.
- `dyn_census.py` — the driver (gdb Python): env assert, core
  parse, region census, pattern search, JSON emission.
- `probe.c` / `patterns.json` — the estate-owned probe target and
  the declared census script (2 planted patterns + 1 negative
  control).
- `check_census.py` — the independent ground-truth checker
  (binutils readelf + a second address derivation; shares no code
  with the driver).
- `run-gates.sh` — the gate battery: build → gcore → refusal
  controls → twin census runs → checker.
- `evidence/` — probe binary, cores, census JSON (+ twin), gate
  logs.

Run the lane through the wrapper, never by invoking the driver
under a hand-rolled gdb command — the wrapper is half the
environment discipline.

## Environment discipline — refuse, don't adapt

- **`PYTHONOPTIMIZE=2` is a hard refusal.** At optimize level 2,
  gdb's own Python modules die on stripped docstrings and the
  session runs half-broken while looking loaded. The wrapper
  refuses, and the driver asserts again inside gdb: either layer
  firing produces `error[FATHOMDYN-ENV]`, exit 2, and **no census
  file written**. Discipline: `PYTHONOPTIMIZE` unset or ≤1 in the
  lane shell, asserted at lane start. (Primo's systemd user
  environment carries level 1; live shells with level 2 have been
  observed — this is not hypothetical.)
- A refusal is a gate result, not an obstacle: record it as
  TRIPPED with its log, exactly as the pilot's gates 1a/1b did
  (direct-gdb and wrapper paths both exercised).

## The census — what the JSON means

Format tag `fathom-dyn-census 1`. Per region: `{start, end,
perms, perms_source, segment, content, file_backed, size,
index}`. Per pattern: `{id, outcome, pattern_len,
pattern_sha256, hits[{address, region, via}]}`. Provenance:
`{gdb_version, python_version, driver_sha256, core_sha256,
core_path, target, elided_region_count}`. **No timestamps
anywhere** — determinism is structural: two runs over the same
core must be byte-identical (`cmp` clean; pilot gate 4).

The load-bearing semantics, from the pilot's gate-3 failure and
its cure (investigate-and-reproduce; the failure is on record,
not edited away):

- **NT_FILE is the mapping truth; PT_LOAD is the content truth.**
  A gcore core does **not** contain every mapping's bytes: the
  pilot core's PT_LOAD table omitted the contents of 5
  NT_FILE-listed mappings while listing them in NT_FILE, and gdb
  reading the core backfills those addresses from the backing
  files silently — interactive use masks the elision completely.
- **Elided regions are first-class.** An uncovered mapping
  becomes an `elided` region: perms derived from the backing
  file's own PT_LOAD table (`perms_source:
  backing_file_pt_load`; `???`/`unknown` when the backing file
  is not an ELF, as for ld.so.cache — recorded, not faked), and
  it is searched in the backing file at the mapping's file
  offset.
- **Every hit is stamped with its source**: `via: "core"` vs
  `via: "backing-file"`. That is the read-through gdb itself
  performs, made explicit and attributable.
- A pattern's `no-hit` outcome with 0 hits is a reported result,
  not an error (the pilot's negative control).
- Ground truth is independent or it is nothing: `check_census.py`
  derives the region set from `readelf -l` PT_LOAD and the
  elided set from `readelf -n` NT_FILE, sharing no code with the
  driver (pilot gate 2: 18/18 in-core, 5/5 elided).

## The live route — watchpoints over a seat session (CE programme L4, 2026-12-18)

The core route above never starts a process. The live
route is its complement, and it is an MCP surface, not a
script: `watch_set` / `watch_hits` / `watch_clear`
(fathom-observe, provider `process`), landed with the CE
adaptation programme's lane L4 (fathom 0.5.0, catalog
305 → 308). It answers the question the core census
cannot: *which instruction touches this address, and how
often*.

- **Targets are seat-session handles, never bare PIDs**
  (design §5). Issue one with `fathom seat issue --pid N
  --seat-root DIR --purpose TEXT`; the handle binds the
  target's exe hash and start time and is re-validated
  on every `watch_set` and on `watch_hits` while the
  watch is live.
- **Mechanism: hardware watchpoints only.** A helper
  agent, `fathom_watch_agent` (installed beside the
  server at `/opt/fathom/bin/`; the workspace forbids
  unsafe in library code, so the ptrace surface lives in
  that bin), attaches per-thread and programs DR0–DR3 +
  DR7. Four slots per target; a fifth watch refuses by
  name (`slots_exhausted`) — no software fallback is
  armed, and every output names the mechanism
  `"hardware"`. Watches are programmed on the threads
  present at attach; threads spawned later are not
  covered (named in `watch_set` output).
- **Yama discipline.** Primo runs `ptrace_scope=1`: the
  agent must be the target's ancestor, hold
  CAP_SYS_PTRACE, or be granted via the target's
  `PR_SET_PTRACER`. The estate fixture grants
  PR_SET_PTRACER_ANY; an uncooperative target refuses at
  attach with a named EPERM error — fail closed, never
  worked around.
- **The census.** Each hit carries the trap RIP, the
  full register set, and 64 stack bytes. The accessing
  instruction is resolved by decoding backwards from the
  trap RIP (the instruction whose end is the trap RIP;
  a rep-string access instead reports the instruction at
  RIP, flagged `at_rip`). Counts per instruction are
  exact and uncapped; stored snapshots cap at 4,096 per
  census with a `truncated` flag. The artefact is
  `fathom-watch-census/1`, persisted under the state
  dir's `watch-sessions/` — the shape the
  `fathom-session-table/1` `watchpoints` section
  carries.
- **Gates (estate fixture `fathom_watch_fixture`, in
  `crates/fathom-observe/tests/watchpoint_seat.rs`).**
  Exact writer census (one instruction, count == writes
  commanded; reads never fire a write watch); access
  census (writer + reader with exact counts, writer
  address identical across watches); determinism across
  repeated runs modulo ASLR (the writer's disassembly
  embeds the field's absolute address — normalize long
  hex runs before comparing shapes); refusal controls
  (bare PID, unknown handle, size ∉ {1,2,4,8},
  misaligned address, unknown watch id, dead target);
  slot exhaustion and reuse after clear. Target-process
  work runs only in the isolated seat, against estate
  fixtures — never against a title without the ruling
  the launch/attach section below demands.

## Launch and attach — refusals, by design

- **Launch mode refuses without a ruling token.**
  `FATHOMDYN_MODE=launch` with no ruling token:
  `error[FATHOMDYN-RULING]`, exit 2, nothing launched (pilot
  gate 6, control TRIPPED). Launch and attach exist in the
  driver only as named refusals (`FATHOMDYN-RULING` /
  `FATHOMDYN-NOTRUN`); the launch route is not implemented.
- Executing a title's binary is running third-party code: it
  needs a **per-title Owner execution ruling** naming the title
  (determination §5). No ruling, no launch — a lane never
  defaults past this line. The core-file route needs no ruling:
  no process is started.
- **`ptrace_scope=1` constrains attach.** Primo runs
  `kernel.yama.ptrace_scope=1`; attaching to an Owner-started
  title from outside its process tree is refused (probed in the
  determination). The attach route requires gdb launched from
  within the target's own process tree, or an Owner sysctl act —
  a system act that is the Owner's to take, not a lane's to
  assume.

## Patterns

- **ASCII-only.** The pilot's `patterns.json` declares `ascii`
  strings. Hex/byte patterns and struct probes (determination
  §4 row 4) are named follow-ons, **not built** — do not promise
  them.
- Patterns are declared in the census script before the run,
  never improvised mid-run.

## GEF — not sourced, and why

The shipped lane is 100% native plain gdb Python on the core
route; **GEF is not sourced**. Measured reasons (determination
probes, primo, GEF 2026.01-1 / gdb 18.1): GEF's `search-pattern`
iterates zero regions on a core while `strings` confirms the
bytes are present, and its `vmmap` reports every core region
`rwx` — the two functions a core census needs are the two GEF
is broken at on cores. GEF also taxes a headless lane: decorated
ANSI/UTF-8 output whose programmatic capture crashes with
`UnicodeDecodeError`, a context pane that fires on every stop
even under `-batch`, and a shipped-docs modular API
(`gef.memory`, `gef.heap`, …) that is absent from the installed
single-file build. GEF remains reserved for live-target
conveniences (live vmmap / live search-pattern) in a future
ruled lane; nothing here depends on it.

## Honest remainders — state them, don't smooth them

- **Wine/PE determination NOT made.** The pilot proves the
  machinery on a native ELF core. Fathom's corpus is
  overwhelmingly Windows PE under Wine / Unity / Unreal: a Wine
  process core is a Linux core of the Wine loader, not a clean
  image of the game's address space, and no claim is made for
  it. A Wine-shaped determination is its own lane.
- **gdb's elision mechanism is not determined.** The kernel
  coredump_filter, VM_DONTDUMP, and duplicate-page dedup were
  tested and excluded; the remaining cause sits inside gdb's
  gcore segment selection and is named *not determined* rather
  than guessed at. Cores not produced by this lane's gcore
  discipline will elide differently; only the gcore shape is
  proven.
- The pilot executed, cored, and read only estate-owned probe
  binaries. No title's content was touched.

## Gates — re-run, don't trust

Before citing any census from this lane, run `run-gates.sh` in
the same session and record each gate TRIPPED / HELD-UNTESTED /
NOT RUN with its evidence: env refusals (1a/1b), maps ground
truth (2), planted magic incl. the negative control (3),
twin-run determinism (4), output shape + independent hash
recomputation (5), launch-route refusal (6). A clean census
without its controls in the same session is UNVERIFIED, not
PASS (verifier clause).

## Bloch

Mechanism work, qompassai-side (fathom); the pilot touched no
game content — the only binaries executed or cored are the
pilot's own probe. Census output is RE-tree evidence: mechanism
and format facts may inform SFW-side specs with origin kept;
verbatim game content stays RE-side, and NSFW-pure content
never crosses.

## Guardrails

- Preconditions: the core file in hand is the one the task names, and the census runs core-first through the scripted gdb lane — NT_FILE is the mapping truth and PT_LOAD is the content truth, and elided regions are reported as first-class results, not gaps to be smoothed.
- Forbidden: executing a corpus binary outside the isolated seat, or presenting a launch/attach route as available — those are refusals without a per-title Owner execution ruling (FATHOMDYN-RULING); stamping a hit from the wrong source — every hit is stamped via core or backing-file, and the two are never conflated.
- Stop conditions: the environment stamps (FATHOMDYN-ENV) do not match the lane's gated state, ptrace_scope blocks the live route, or the core does not parse — stop and name it.
- Owner-escalation acts: a per-title execution ruling for launch/attach routes is an Owner act, never a lane act.

## Outputs

- Artefacts: the dynamic census artefact — fathom-dyn-census 1 JSON over the core's regions with declared-pattern hits stamped via core or backing-file, elided regions first-class, and, on the live route, the watchpoint family's hit records.
- Homes: the calling lane's record home; cores and seat state live in their own homes and are never moved by this skill.
- Formats: fathom-dyn-census 1 JSON, plus the watch family's own result shapes on the live route.
- Verification: region counts reconcile against the core's NT_FILE mappings; every hit's stamp source is named in the artefact itself.
- Failure output: the refusal verbatim, naming the environment stamp, core, or ruling state it failed on.
