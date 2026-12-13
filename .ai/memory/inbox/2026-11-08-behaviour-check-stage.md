---
origin_lane: qompassai
content_label: general
---

# Behaviour-check stage: the §4.1 ledger generalizes to pipeline records (2026-11-08)

Build (D-1097, from the Craft Anything review's verdict (b)):
fathom's claims-ledger machinery was designed for reconstruction
proofs, but its discipline — structured-fact claims, digest-bound
records, shape-before-evidence validation, a pure evaluator that
writes nothing, per-claim outcomes, a mechanical aggregate, and
refusal (never an outcome) for tampered records — transfers
unchanged to a different record family: per-title behaviour
obligations for the Lane D remake pipeline. The stage landed as
`crates/fathom-core/src/behaviour.rs` + an examples/ pipeline
runner on branch `pax/behaviour-check-20261108` (commit 93af85b),
with NO new MCP tool shapes: a pipeline stage is a library plus a
runner, not catalog surface. Lesson: when a new checking need
appears, first ask whether the §4.1 pattern already answers it
before proposing surface.

Design points worth keeping:

- Comparison rule v1 is `exact` field-by-field equality over
  claim keys (extra observed keys ignored, §4.1.7 rule 6).
  Tolerance and likeness scalars are refused at parse time by
  the closed rule set; the Craft Anything likeness percentage
  was the counterexample — a proxy gate that reports comfort
  instead of which measured fact failed.
- The gate is total: `blocked` covers failed, unexplained-open,
  unresolvable-evidence, an empty ledger, AND a ledger with
  zero discharges — an all-open-with-reason ledger has checked
  nothing, however honest its reasons.
- A discharge record carrying both evidence and an open reason
  is a parse refusal: the record is contradictory, and
  contradictory records are refused, not adjudicated.
- Evidence grades are named in the design (end-to-end run
  artifacts / test-suite runs / golden-value fixtures) because
  they are not equal: a test-suite discharge's claim↔test
  correspondence is reviewable in retained source, not
  machine-proven. Naming the grade keeps the weaker grade from
  silently passing as the stronger one.

Gate state at filing: code committed fmt-clean; cargo build /
test / clippy gates PENDING — primo's heavy slot was held by
another programme's production run for the whole session and
the slot discipline forbade competing. The pending commands are
recorded verbatim in the task report
(~/workspace/restricted-remakes-20261108/behaviour-check/REPORT.md).
An unverifiable gate is reported as pending, never as passed.

Friction (would hit the next agent too):

- primo-ssh heredocs mangle `$` expansions: author files
  locally and scp them; do not debug the mangled output as if
  it were the file you wrote.
- `rustup`/`cargo` are absent from non-login SSH shells on
  primo; every Rust command needs `bash -lc` (the
  local-fathom-game-extract skill states this; it still cost
  one failed call before being applied).
- The Magic Coin crate's smoke binary from an earlier spike
  build was already present in the worktree target dir, but
  its recorded values predate two commits; a discharge must
  re-run and retain fresh stdout rather than cite the stale
  record — the ledger's digest-pairing rule exists for exactly
  this, and the pilot ledger's smoke obligations were authored
  to force the fresh run.

Evidence: fathom branch `pax/behaviour-check-20261108` commit
93af85b (local, unpushed); design note
~/workspace/restricted-remakes-20261108/behaviour-check/DESIGN.md;
pilot ledger
~/workspace/restricted-remakes-20261108/behaviour-check/coin-obligations.json
(15 obligations); task report
~/workspace/restricted-remakes-20261108/behaviour-check/REPORT.md.
