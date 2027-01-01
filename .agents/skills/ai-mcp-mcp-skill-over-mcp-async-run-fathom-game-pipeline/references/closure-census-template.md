# Closure census — template + checklist (carried into this skill, G-01)

> Provenance: carried verbatim (body below the rule) from hatch
> `~/workspace/re-completeness-audit-20261219/CLOSURE-CENSUS-TEMPLATE.md`,
> the instrument of record of the RE completeness contract
> (2026-12-19). It answers the 2026-12-19 failure in which a
> plan-scoped "done" was reported as a title's "done" (58 tracker
> rows struck in the retroactive audit): the census is
> instantiated from this form at programme start and filled as
> work lands — never reconstructed afterwards.

---

# Closure census — template + checklist

The instrument of the RE completeness contract (AGENTS.md,
2026-12-19). One census per title, opened when the title's
programme opens and filled in **as the work lands** — never
reconstructed afterwards. A title may be reported "complete"
only when this census shows zero unreconciled classes, and the
completion report carries the census plus its residual line.

Copy this file into the title's programme home as
`CLOSURE-CENSUS.md` and keep it current at every stage gate.

---

## Census header

- Title / slug:
- Original holding (machine + path + archive SHA-256):
- Engine / runtime (name + version, from the artefact):
- §3 state + ruling anchor:
- Programme home (machine + path):
- Census opened (date) / last reconciled (date):

## Class table

One row per artefact class **of the original**. Enumerate the
classes from the original's own inventory (two independent
enumerations, reconciled — the E-22 discipline), not from the
plan. Add rows for every class the inventory shows; the standard
classes are the floor, not the ceiling.

| # | Artefact class | Population (count + bytes, enumeration anchor) | Disposition | Named home / ruling anchor | Evidence anchor |
|---|---|---|---|---|---|
| 1 | Code — assemblies / modules (list each) | | | | |
| 2 | Code — native binaries | | | | |
| 3 | Code — scripts / bytecode | | | | |
| 4 | Data — tables / configs | | | | |
| 5 | Data — text / dialogue / localization | | | | |
| 6 | Assets — textures / sprites | | | | |
| 7 | Assets — meshes / models | | | | |
| 8 | Assets — animation (clips, controllers, rigs) | | | | |
| 9 | Assets — audio (music, voice, SFX) | | | | |
| 10 | Assets — video / cutscenes | | | | |
| 11 | Assets — fonts / UI | | | | |
| 12 | Assets — shaders / materials | | | | |
| 13 | Runtime semantics — game logic / formulas | | | | |
| 14 | Runtime semantics — scene / level structure | | | | |
| 15 | Runtime semantics — save / persistence format | | | | |
| 16 | Runtime semantics — network / platform services | | | | |
| 17 | Packaging — installers, manifests, DRM/encryption carriers | | | | |
| 18 | (add every further class the inventory shows) | | | | |

Disposition vocabulary — exactly one per row:

- `EXTRACTED→ADAPTED` — landed in the fleet; the named home
  (repo + path, or MCP/tool/skill) is in the row.
- `CLEAN-ROOM BUILT` — rebuilt; the build proof anchor is in
  the row.
- `DECOMPILED` (code rows) — decompilation artefact + tool +
  coverage count (files/methods recovered of total).
- `NAMED-EXEMPT` (code rows) — exemption rationale + the
  evidence the class carries nothing title-specific (e.g.
  metadata census showing framework-only content).
- `EXCLUDED — Owner ruling` — ruling date + record anchor.
- `REFERENCE-ONLY — Owner ruling` — ruling date + record anchor.
- `LOST — named` — artefact unrecoverable; the loss, its cause,
  and its consequence stated in the row. A named loss is a
  disposition; a silent one is a defect.
- `UNRECONCILED` — anything not yet dispositioned. **The census
  is open while any row reads UNRECONCILED.**

## Reconciliation block (fill at every stage gate)

- Rows total / dispositioned / UNRECONCILED:
- Population check: sum of class populations vs the original's
  inventory total (must match; a mismatch is a finding, not a
  rounding note):
- Export shortfalls (every failed/empty/partial export, each
  with its disposition — retained at source grain, cured, or
  LOST — named):
- Scope boundary of the current plan, stated in one sentence —
  and the sentence that must appear in every status drawn from
  this plan: "this plan's done is not the title's done" wherever
  the boundary excludes a class.

## Completion block (fill once, at close)

- [ ] Zero UNRECONCILED rows.
- [ ] Every code row DECOMPILED or NAMED-EXEMPT.
- [ ] Every class population reconciles to the inventory total.
- [ ] Clean-room build proof banked (three targets) or the
      title's close is an Owner-ruling close (exclusion /
      reference-only) — name which.
- [ ] E-21 preflight CLEAN for the removal set, cited.
- [ ] Residual line (mandatory, in the completion report, in
      the same breath as the claim): what was NOT done —

      > Residual: …

- [ ] Removal executed only after all boxes above; removal
      record cites this census.

---

## Checklist — the failure modes this instrument exists to catch

Run at every stage gate and again before any "complete" is
written anywhere (record, tracker, chat):

1. **Plan-scope check.** Does the stage/plan that just closed
   exclude any artefact class (visuals, audio, runtime code,
   a carrier format)? If yes, no status drawn from it may use
   the word "complete" for the title — only for the stage,
   with the boundary attached. (The Maji_Iki miss.)
2. **Render/proof check.** Does any gate claim proof of the
   game while proving a harness, a replay, or a data pipeline?
   Name what the artefact under proof actually is. (The
   Maji_Iki S7 strike.)
3. **Zero-content check.** For every class the build claims,
   count the shipped artefacts (textures shipped 0/299 is a
   failed gate, not a deferred one). A gap named at stage N
   and still open at stage N+2 blocks closure until it is
   dispositioned in this census.
4. **Custody check.** For every extracted class: where do the
   bytes live now, and will they survive the seat's removal?
   Extraction into a seat that is later removed without a
   named home is loss, not extraction.
5. **Register check.** Do the tracker, the programme record,
   and this census agree on the title's state? A disagreement
   is a finding; reconcile in the act, in favour of the
   artefact. (The tracker/DISTANCE divergence, audit finding 2.)
6. **Self-contradiction check.** Read the record's own gap /
   residual text against its headline state. If the body says
   "census, not complete", the headline may not say "complete".
   (Audit finding 3.)
7. **Decompile-before-ruling check.** No class is ruled
   unreadable, reference-only, or exempt without a
   decompilation/recovery attempt with the best available
   tooling, recorded in the row.
8. **Residual-line check.** The completion report names what
   was NOT done, in the same breath as the claim — Owner-table
   items, named losses, exempted code, excluded classes.
   A completion report without a residual line is not a
   completion report.

---
ADDENDUM (Owner ruling 2026-12-19 14:02 PT): FINAL VALIDATION GATE — the census is not closable until the clean-room build has been MADE AND PLAYED natively on Linux: the native build launched and actually played (not Wine/Proton, not a smoke/replay/playthrough harness), with the play evidence (build hash, machine, date, what was played) recorded as a census line. Titles previously marked MEETS CONTRACT are conditional until their native-play evidence is on file.
