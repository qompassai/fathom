---
name: ai-mcp-mcp-skill-over-mcp-async-expand-scoped-monobehaviours
description: >-
  Recover MonoBehaviour payload values that a whole-holding fathom expansion loses to its per-run retention/sample cap, by expanding one SerializedFile at a time (largest asset file first), each in its own scope directory with the Managed tree in scope, then joining values to classes through the per-object (file, path_id) index. Use when a Unity Mono title's ScriptableObject settings (achievements, dialogue wiring, content-filter buckets, unlock tables) or PlayMaker FSM tuning values are decoded-and-digested but not value-retained, when a record names an expansion retention gap, or when a clean-room build needs the recovered value layer from proof-retained JSON. Covers fathom's `expand_unity_monobehaviours` used per-scope; the tool's own operation is the sibling census skill. Trigger keywords: scoped expansion, per-file expansion, retention cap, value samples, expand_unity_monobehaviours, ScriptableObject payload recovery, FSM tuning values, @r4 float.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: pixel-art-re-20261220 (Succubus Successor Leg A)
  content_label: sfw
  covers_tools:
    - expand_unity_monobehaviours
  generated_from: CLOSURE.md of record (Succubus Successor, fathom 0.9.12, 2026-12-20) + RECORD #250 (2026-12-06)
---

# Scoped per-file MonoBehaviour expansion — payload-value recovery past the retention cap

Registered skill **SK-0689** (skill-trust registry, 2026-12-20).

> The tool itself — call shape, schemas, refusal contracts — is
> operated by the sibling skill
> `ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity`
> (its `expand_unity_monobehaviours` section). This skill is the
> *recovery method* around that tool: how to get the values a
> whole-holding run provably drops. The UnityPy typetree route
> (SK-0682, `ai-mcp-mcp-skill-over-mcp-async-extract-unity-mono-full`)
> is a different instrument for a different deliverable (payload
> files on disk); do not conflate the two.

## The failure this method cures

A whole-holding `expand_unity_monobehaviours` run decodes the
population but retains only a bounded sample of values — fathom
0.9.12 retains **at most 4,096 value samples per run** and offers
no class-filter argument (RECORD #250's run hit the earlier
33,554,432 B canonical retention cap the same way). The result
looks complete — counts reconcile, digests exist — while the
payload values a build actually needs (setting rows, tuning
numbers) are silently unretained. A census that reconciles counts
but not values has not recovered the data layer.

**Cure landed 2026-12-21** (fathom main `48bdd5b`; ships in
0.9.14): the tool now takes `value_sample_classes` — the named
classes' caps apply per class instead of across the run — plus
caller-set bounds `value_sample_class_limit` (per-class sample
cap, default 4,096, ceiling 65,536) and
`value_sample_class_bytes_limit` (per-class byte budget,
default 67,108,864, ceiling 268,435,456), each refused by name
without a filter, at zero, or past its ceiling. The record
reports per-class decoded/retained/omitted/truncated counts and
any unmatched selector by name; nothing is silently dropped.
The scoped method below remains the working shape — one file
per run keeps records bounded and joins exact — but a filtered
run per scope now retains the named class **in full** under
bounds sized from the census (see step 4).

## The method

1. **Census first.** `census_unity_monobehaviours` gives the
   population and per-class counts every retained value must
   reconcile against; build the per-object **(file, path_id)
   index** from it. Values are joined to classes through this
   index, never through filenames or ordering.
2. **Scope per SerializedFile.** For each file to expand, stage a
   scope directory containing that one SerializedFile **with the
   Managed tree in scope** — expansion refuses
   `class not found in Managed metadata` without it. Scoped copies
   are working copies: remove them at close; the seat's
   `extracted/` tree plus the fathom config re-derive them.
3. **Largest asset file first.** Order scopes by payload weight
   (the settings-bearing `sharedassets*.assets` before levels) so
   the highest-value layer is proof-retained even if the lane
   stops early, and so the cap's effect per scope is measured on
   the biggest population first.
4. **One expansion run per scope.** Each run gets its own 4,096
   value-sample budget. Retain every run's output as its own file
   (`expand_<scope>.json`); never merge runs before the join —
   path_ids collide across files and only the (file, path_id)
   index keeps them apart. On fathom 0.9.14+, run each scope
   **filtered**: `value_sample_classes` naming the class(es) the
   scope must recover, with `value_sample_class_limit` set from
   the census population and `value_sample_class_bytes_limit`
   from population × measured bytes-per-sample. Read back
   `value_samples_by_class`: `truncated: true` means a bound
   still bit — raise it or split the scope; `omitted` must
   reconcile to zero for a class claimed recovered.
5. **Join and extract the value layer.** Join retained values to
   classes via the index; write the recovered artefacts as
   separate proof-retained JSON (settings rows, wiring summaries,
   tuning tables), each with its sha256 in the record.
6. **Report the residual arithmetically.** Retained vs population
   per class, by scope. What the cap still dropped is a named
   residual with a named cure (a fathom retention raise or a
   class-filtered expansion argument) — never absorbed into a
   "recovered" headline.

## The `@r4` float pitfall

Expansion encodes single-precision floats as `@r4` values carrying
the IEEE-754 bit pattern as hex. The hex is **big-endian byte
order as written**: `4019999a` decodes to **2.4**, `41a00000` to
20.0. Reading the pattern little-endian (or as an integer) yields
plausible-looking garbage that survives casual inspection — the
build lane on this title caught exactly this. Decode: parse the
hex as a big-endian u32, reinterpret as f32. Any tuning table
generated from expansion output states its decode in the
generator, and a known-value spot check (a speed or HP whose
plausible range is known) gates the table before use.

## Verification (Succubus Successor, fathom 0.9.12, 2026-12-20)

Whole-holding archived expansion: 55,477 / 55,491 MonoBehaviours
decoded, only 4,096 value samples retained — the gap of record in
RECORD #250 §5/§7. Scoped runs (resources, globalgamemanagers,
sharedassets0/1/2, level0/1/2) recovered:

- **ScriptableObject payloads in full** — all four named settings
  from `sharedassets0.assets`, proof-retained as
  `recovered/setting-values.json` (741,873 B, sha256 `d85ff1c3…`):
  AchievementSetting 34 rows; DialogDataSetting 60 groups / 575
  wired lines; R18FilterSetting 6 locale buckets; WeaponSkinSetting
  9 rows; plus PlayMakerGlobals, FMOD Settings, TMP_Settings.
- **FSM values partially** — 4,592 / 17,433 PlayMakerFSM payloads
  value-retained across scopes; 1,301 of them carry combat tuning
  variables (HP / MAXHP / ATK / EXP / Speed / WalkSpeed …),
  extracted to `recovered/fsm-tuning.json` (sha256 `c4532ce2…`)
  with floats in the `@r4` form above.
- ~~**Residual R1 stands**: 12,841 FSM payloads remain
  decoded-and-digested but not value-retained. Scoping raises the
  recovered fraction; it does not repeal the per-run cap. The cure
  is a fathom tooling item, named in the closure census — this
  method does not route around it silently.~~ **Struck
  2026-12-21**: the named cure landed (fathom main `48bdd5b`,
  see the cure note above). Re-verified against the retained
  Delilah scopes with a filtered run per scope
  (`value_sample_classes: ["PlayMakerFSM"]`,
  `value_sample_class_limit: 16384`,
  `value_sample_class_bytes_limit: 201326592`):
  sharedassets0 retained 248/248 FSM payloads, sharedassets2
  **10,247/10,247**, level2 **6,385/6,385** — omitted 0,
  truncated false in all three, reconciling exactly with the
  census populations. R1 is cured at the tool level; the
  remaining act is a recovery re-run over the scopes to
  regenerate the full FSM value layer (the 4,592-payload
  `fsm-tuning.json` of record is superseded by that re-run,
  not by this amendment).

Full figures: `references/ground-truth.md`.

## Failure modes

- **Scope without Managed** — every object refuses
  `class not found in Managed metadata`. The Managed tree is part
  of the scope, not an optimisation.
- **Flat joins** — joining on path_id alone cross-contaminates
  files; the join key is always (file, path_id).
- **Cap-blind reporting** — quoting a scope's decoded count as its
  retained count repeats the original failure. Decoded, digested,
  and value-retained are three different states; name which one
  every number is.
- **Little-endian `@r4`** — see the pitfall above.

## Guardrails

- Preconditions: the whole-holding census has reconciled the population (counts and digests), the scope directory is staged with the Managed tree in scope, and the scoped runs go per-file, largest first.
- Forbidden: reporting decoded values as recovered from a whole-holding run — decoded is not value-retained (the per-run retention cap, 4,096 value samples in fathom 0.9.12, drops the rest silently); working around a 'class not found in Managed metadata' refusal — the scope is incomplete, the refusal is the contract; reading an @r4 field little-endian (the hex is the big-endian IEEE-754 bit pattern); joining scoped outputs on path_id alone (path_ids collide across SerializedFiles — the join key is (file, path_id)).
- Stop conditions: the retained count does not reconcile against the census population — stop and report the retained fraction with the remainder as a named residual; a residual is never absorbed into a recovery claim.
- Owner-escalation acts: raising the retention cap or adding a class filter is a fathom tooling act under its own authorization; this skill names the residual and its cure, it does not widen the tool.

## Outputs

- Artefacts: the scoped expansion outputs per SerializedFile (payload values retained per file), and the recovery report: retained counts against the census population, with any remainder carried as a named residual.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: retained values reconcile per file against the census index (the (file, path_id) key), and every headline number is the retained fraction over the population — 4,592 / 17,433 is reported as exactly that, never as 'recovered'.
- Failure output: the tool's refusal verbatim, naming the target it failed on
