# Cubism model recovery — `recover_cubism_models` (reference annex)

Moved verbatim from SKILL.md (2026-12-24, maintenance-suite SKILL_TOO_LONG cure). The section below is the original text, unedited.
## Cubism model recovery — `recover_cubism_models` (landed 2026-12-07)

Observe-class; name it in `allow_tools`. Recovers complete Live2D Cubism model
sets — moc3, textures decoded to PNG, model3/cdi3, motion3 clips — from Unity
bundles, loose trees, and ZIP archives, under the same output confinement law
below. Landed on fathom main `c698e32` (registry 252 → 253) as the composed
train's follow-up; gate record
`~/workspace/fathom-cubism-reconstruct-20261129/GATE-REPORT.md`, landing record
`~/workspace/extraction-creation-skills-20261206/C3-LANDING.md`.

Proof of record: aria-succubism 57/57 models recovered from Unity bundles
(1,053 clips reconciled: 990 Cubism-bound + 24 not-bound + 39 parse-failed,
each listed); Yukie ZIP 5/5 models, 214/214 motion3; loose-path recoveries
sha256-identical to the source moc3s; determinism twin-run 2,524 files
byte-identical.

Named limits (from the gate report — limits of the tool, not defects to route
around):

- **F1 — mid-payload moc3 corruption is undetectable on the loose/ZIP path.**
  The moc3 is an opaque blob by design; the loose path checks magic + version +
  the bytes present, and with no external hash a flipped payload byte is
  indistinguishable from a valid model. The Unity path is unaffected (exact
  array consumption).
- **F3 — verdicts are manifest-status; files are still written.** A model
  demoted to `status:"review"` has its (partial) set written under the output
  dir. A consumer that ignores manifest `status` receives defective bytes —
  always read the manifest verdict, never treat file presence as recovery.
- **cdi3 Groups do not survive Unity import.** Recovered model3 Groups are
  empty for Unity-sourced models — a declared conversion loss in the manifest,
  matching the source data, not a recovery defect.
- **Structural validation is v5-scoped.** Truncation / dangling-offset
  detection (`cubism::check_moc3_structure`, the F2 cure) applies to moc3 v5;
  other versions proceed on magic+version with a manifest note that the
  structural check is unavailable — no false declines.
- **Census cross-check limit (G-B):** `census_cubism_model` reads moc3 v5
  only. Recovered v3 moc3s are valid recovery output, but the census refuses
  them (`unsupported_target`) — do not read a census refusal as a recovery
  failure.

