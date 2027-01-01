---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-runtime
description: >-
  Inspect a managed runtime (Mono or IL2CPP) inside a
  seat target with fathom's mono family (mono_attach /
  mono_enum / mono_instances / mono_resolve) over
  seat-session handles, through the seat-only collector
  the target was launched with: runtime census with
  content-derived census ids, live instance search with
  its mechanism and bound named, and member resolution —
  methods to native addresses, instance fields to byte
  offsets, static fields to values. Use when a lane
  faces a Unity/Mono/IL2CPP target and needs the
  managed view CE's Mono dissector gives: what classes
  exist, where their instances live, and how their
  fields are laid out. Trigger keywords: mono_attach,
  mono_enum, mono_instances, mono_resolve, mono,
  il2cpp, unity, managed runtime, fathom_mono.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: qompassai
  content_label: sfw
---

# ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-runtime — managed runtime inspection over the seat

The orchestration layer over fathom's mono family (CE
programme lane L5, landed 2026-12-18, fathom 0.7.0). The
tools are composite; this skill carries the procedure:
how the collector reaches the runtime, what each answer
means, and where each mechanism stops.

## The seat comes first (design §5, binding)

Every target is a **seat-session handle** (`seat-…`)
issued by the operator for a process running in the
isolated seat; a bare PID is never a target and refuses.
The family observes — it never writes target memory
(writes belong to the patch lane, L6, through its own
discipline).

## The collector (design §4)

Runtime truth lives inside the target, so the seat
harness launches the target with the collector
preloaded (`LD_PRELOAD`) and
`FATHOM_MONO_COLLECTOR_SOCKET` naming its Unix socket.
The collector is inert unless that variable is set, and
it speaks only documented public runtime APIs (the
`mono_*` embedding surface, the `il2cpp_*` surface) —
no offsets into runtime internals, no version tables.
The tools find the socket by reading the path from the
validated target's own environment and **require it to
live under the seat root**; a socket anywhere else
refuses (`AccessDenied`), and a target launched without
the collector refuses by name (`TargetUnavailable`).
Every call re-validates the seat handle and
re-handshakes — there is no session state to go stale.

A Unity player is launched the same way: build or stage
the player in the seat, launch it under the harness
with the collector preloaded, issue the seat session,
and the four tools work unchanged — IL2CPP detection
wins over Mono when both surfaces are mapped (a
Mono-hosted Unity player maps Mono-derived libraries;
an IL2CPP player never hosts a Mono domain).

## The workflow

1. **Attach** — `mono_attach {target}` returns the
   runtime kind (`mono` / `il2cpp`), the embedding
   surface detail, and the loaded-assembly count. If it
   refuses with "not launched with the seat collector",
   the launch contract is missing, not the runtime.
2. **Census** — `mono_enum {target, what, filter?}`
   with `what` one of `assemblies`, `classes`,
   `fields`, `methods`. Entries carry what the runtime
   itself reports: classes with field/method counts,
   fields with runtime-reported byte offsets and static
   flags, methods with parameter counts. The `filter`
   is a substring over the entry name (classes also
   match assembly; fields/methods match `Class.Name`).
   The fields/methods replies carry a `skipped` list:
   any class whose own enumeration failed is named
   there and the census completes without it — a
   skipped name is reported, never silently dropped,
   and the census is not marked exhaustive while the
   list is non-empty. (Before the D2 cure, the first
   unresolvable flat class name — nested and generic
   helper classes report flat names — failed the
   whole enumeration.)
   Every census carries a **content-derived id**
   (`mono-<16hex>` over what + filter + entries):
   identical runtime state reproduces the identical id,
   so a census can be diffed across runs and restarts.
3. **Find instances** — `mono_instances {target,
   class}` returns the live object addresses. The
   answer names its **mechanism** and its **bound**:
   - IL2CPP: `liveness_static_roots` — the runtime's
     own liveness calculation, but driven from roots
     the collector censuses itself: every live object
     any static field holds, in every image (corlib
     included; value-type statics are walked for the
     references they contain), each root checked
     against the filter and fed to a from-root
     calculation, with the runtime's own from-statics
     calculation as a second arm. The collector-side
     census is load-bearing, not decorative: the
     from-statics calculation skips corlib classes by
     design, and on a player whose game classes have
     not yet run their class initializers every other
     class's statics are still zero — its root set is
     empty and it returns 0 for every class (defect
     D1, measured on a real Unity 6000.3 player; the
     mock fixture cannot show this, it seeds objects
     directly). Objects reachable only from roots no
     static field holds (native scene-graph slots,
     stack locals) are outside it. A class can also
     truthfully have zero instances in this bound —
     e.g. a scene singleton before any scene has
     loaded, whose `Reference` static is still null.
   - Mono: `static_root_walk` — the public embedding
     API exposes no heap enumeration, so the walk roots
     at the static reference fields of the classes in
     the target class's **own image** and follows
     reference fields and reference-array elements.
     Rooting wider is not a bigger net, it is a crash:
     touching arbitrary framework statics from a
     foreign thread aborts the runtime (measured on
     the fixture). Objects reachable only from other
     images' statics, native roots, or stack locals
     are outside the walk.
4. **Resolve members** — `mono_resolve {target, class,
   field|method}` (exactly one of the two):
   - a **method** → its native code address (Mono:
     JIT-compiled on demand; IL2CPP: the method's
     function pointer). This is CE's `FINDMONOMETHOD`
     step — the address a patch or a breakpoint needs.
     Addresses are stable across calls in one run.
   - an **instance field** → its byte offset from the
     object base, as the runtime lays it out. Field
     order in memory is the runtime's layout, **not**
     declaration order — always take offsets from the
     resolve, never from the source.
   - a **static field** → its value, read through the
     runtime's own accessor (a string static comes back
     as the string; a reference static as the object
     address, which chains straight into
     `mono_instances` cross-checks or a dissect).

## Cross-checks that close the loop

- **Static vs runtime census**: run the managed
  metadata census (`fathom-managed` over the assembly
  file) beside `mono_enum` — for a well-formed assembly
  the field/method name sets agree per class. A
  runtime-only member is a runtime-synthesized one
  (Mono reports an implicit `.ctor` for structs); a
  static-only member is a member the runtime has not
  loaded.
- **Runtime offsets vs raw bytes**: read an instance
  through the seat (`ProcMemory` / dissect) at the
  resolved offsets — the values must match the game's
  known state. `dissect_compare` over several instances
  must show the varying fields inside its differing
  ranges and the shared class header outside them.
- **Registry statics**: a static reference field (a
  registry's `Current`) resolves to an object address
  that must be one of the `mono_instances` results for
  its class.

## Measured (the planted fixtures, 2026-12-18)

The gate fixtures plant the same three entities on both
backends (an embedded-Mono host running a compiled
assembly; a mock IL2CPP host exporting the real
`il2cpp_*` surface). On both: attach reports the right
runtime kind, the census carries the planted classes,
`mono_instances` returns exactly the 3 planted
instances, `TotalSpawned` resolves to 3, the registry's
`Current` resolves to one of the found instances, and
the `Heal` method address is non-null and stable across
calls. On the Mono backend the runtime census and the
static metadata census of the same assembly agree
field-for-field and method-for-method on every planted
class (6/6 sets), and the planted values (Health
100/205/300, tokens, names "alpha"/"bravo"/"charlie")
read back exactly through the seat at the resolved
offsets; `dissect_compare` over the three instances
shows the varying fields in its differing ranges and
the shared header outside them. The live probe after
the 0.7.0 install reproduced the exercise through the
installed binary and collector on both backends,
including the default-deny → admitted transition. The
Unity-player variant of the gate stands ready
(`FATHOM_MONO_UNITY_FIXTURE`) and waits on a licensed
Editor build — the Owner's account act.

## Measured (the real player, 2026-12-18, fathom 0.9.4)

Against a real IL2CPP player (cumpartment-linux,
Unity 6000.3.15f1, seat copy manifest-verified),
through the installed collector, across four boots
with identical results: attach `il2cpp`, 139
assemblies; classes 23,478; fields 99,537/99,537
with `skipped` empty (the pre-cure census hard-failed
on the first nested helper class); methods 154,764
total, returned at the 100,000 cap. Instances in the
player's early-boot state (no scene loaded yet):
`System.Object` 676, `System.String` 659,
`System.RuntimeType` / `System.Type` 6 each — all 0
for every class before the D1 cure. Classes with no
static-reachable instance in that state answer 0
truthfully (`CultureInfo`, `TimeZoneInfo`, the
game's `GameManager` — its singleton `Reference`
static is still null), while `mono_resolve` still
resolves their members (`GameManager.Awake` → its
MethodInfo address).

## Bounds and refusals

- Census entries cap at 100,000 per call; instances at
  4,096; the Mono walk visits at most 250,000 objects
  at depth 64. Truncation is reported (`truncated`),
  never silent.
- An unknown class refuses by name — an empty instance
  list is a real answer only for a class that exists.
- A string static on the Mono backend reads through
  the runtime's UTF-16 payload; on IL2CPP a string
  static reports its object address (the public
  surface offers no pinned read of a static string's
  characters) — the asymmetry is in the answer's
  `unmaterialized` note, never hidden.
- The collector frame caps at 64 MiB; a larger reply
  refuses rather than allocates.

## Failure modes seen

- **Attach refuses on a healthy target**: the launch
  contract, not the target — relaunch under the seat
  harness with the collector preloaded and the socket
  variable set.
- **Instances found on one backend, missed on
  another**: check the named bound before suspecting
  the class name — an object held only by a native
  root or another assembly's statics is outside both
  mechanisms' stated reach.
- **Instances 0 for every class on a real IL2CPP
  player**: the starved-root signature of D1 — the
  runtime's from-statics root set is empty (corlib
  skipped by design, game statics not yet populated).
  Cured at 0.9.4 by the collector-side root census;
  if it recurs, compare against a class that must
  have static-held instances (e.g. `System.Type` via
  the `RuntimeType` statics) before suspecting the
  class name.
- **Offsets that disagree with the source file**: the
  runtime reorders fields (a string reference lands
  before the scalars it was declared after). Trust the
  resolve; the source order is not the layout.

## Guardrails

- Preconditions: the seat target was launched with the seat-only collector, and the seat-session handle in hand is the target the task names — the seat comes first, per this skill's own design section.
- Forbidden: working around the collector or the seat boundary to reach a target another way; reporting a census id or instance address from a different session than the one named; treating an inferred layout as measured where the mechanism's bound is stated.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the managed-runtime readings — the runtime census with its content-derived census ids, live instance search results with the mechanism and bound named, and member resolutions (methods to native addresses, instance fields to byte offsets, static fields to values).
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: census ids are content-derived and re-read against the session that produced them; instance counts and offsets quote the tool results exactly.
- Failure output: the tool's refusal verbatim, naming the target it failed on
