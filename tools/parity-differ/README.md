# parity-differ — behavioural-parity differ for clean-room rebuilds

`parity_differ.py` is the fleet parity harness: it judges a
clean-room rebuild of a Godot `dialogue_manager` title against
spec-derived expectations, on three legs.

- **Corpus leg** — the rebuild binary's own census route
  (route A) against this tool's independent census route
  (route B, implemented from the dialogue_manager
  source-format spec) over every compiled dialogue resource:
  per-resource presence, `raw_text`, line count, titles, and
  all line-class counts.
- **Walk leg** — for each `fixtures/*.walk.json`, the rebuild's
  dialogue-slice run against the fixture's spec-derived
  expectations: end state field-for-field, trace facts (first
  line, choice points, required lines, per-kind event counts,
  summary counts, recorded callees), surface state (subset
  semantics), and the save round-trip verdict. Fixtures may
  declare known divergences and may carry a validated `seed`
  block (the walked entry's gating state, checked against its
  own declared predicates before any walk runs).
- **Callee leg** — the recorded presentation callees judged
  against a scene runtime's behaviour, derived from executed
  evidence routes (scene census, runtime-source probes,
  animation sidecar census) under per-title rules.

Exit status is 0 only at full agreement; every divergence is
itemised in the JSON report with a cause class
(`missing-surface` / `defect-of-original` / `rebuild-error` /
`sentinel-planted`). The `sentinel` and `callee-sentinel`
modes are the harness's self-proof: planted divergences and
planted evidence must move the verdicts exactly as engineered.

## Dual usability

Scriptable: every mode is a non-interactive CLI with a JSON
report and a meaningful exit code. By hand:

```
python3 parity_differ.py run \
  --imported <dir with *.dialogue-*.tres> \
  --binary <rebuild binary> \
  --state-file <title state json> \
  --fixtures <fixtures dir> \
  --out <report.json> [--route-a <pre-generated census json>] \
  [--subject-config <subject.json>]

python3 parity_differ.py sentinel \
  --imported ... --binary ... --state-file ... \
  --fixtures <fixtures dir> --outdir <dir> \
  [--subject-config <subject.json>]

python3 parity_differ.py callee \
  --pck <extracted pck dir> --crate-src <runtime src dir> \
  --sidecars <sidecar dir> --callee-config <callee.json> \
  --out <report.json>

python3 parity_differ.py callee-sentinel \
  --pck ... --crate-src ... --sidecars ... \
  --callee-config <callee.json> --outdir <dir>
```

(`--mia-states` is accepted as a legacy alias for
`--state-file`.) Python ≥ 3.12, standard library only.

## Configuration, not code

Everything title- or subject-specific is data:

- **Subject config** (`--subject-config`): the subject
  binary's `census_argv` / `slice_argv` command templates
  (placeholders `{binary}`, `{imported}`, `{out}`, `{state}`,
  `{inputs}`, `{resource}`, `{title}`) and the `seed_schema`
  (start keys by type class: `ints`, `strings`,
  `string_lists`, `objects`). Defaults are the first subject's
  contract of record; `config/modapp.subject.json` states that
  contract explicitly.
- **Callee config** (`--callee-config`, required for the
  callee modes): the callee set, scene-fact patterns,
  runtime-source probes, per-callee verdict rules and notes,
  the sentinel's expected-real map, and its planted-evidence
  fixtures. `config/modapp.callee.json` is the first title's
  config, carried from the seat differ in substance.

## Provenance

Built by the Modification App 0.12.3 pipeline (parity rungs
1–6, 2026-12-17/18) and taken to AGREE at rung 6: corpus 45/45,
walks 44/44 WALK-AGREE, end-state 706/706, surface 387/387,
callees 9/9 AGREE, walk sentinels 4/4, callee sentinels 3/3,
zero divergences (RECORD-PARITY-6). Promoted from seat-only
to this fleet home under Owner ruling 2026-12-20 (RE gap
register G-33). The promoted code derives from the rung-4
survivor of the seat differ; the rung-6 differ binary state
and the primo seat tree were removed before the promotion
act — see the promotion record in the register entry for the
full census, including what did not survive.

`examples/modapp/fixtures/` carries the five walk fixtures
that survive on hatch from the original title, as provenance
and as fixture-shape examples. Expectations in a fixture are
transcribed from the spec of record, never from a rebuild's
own output.

## Smoke gate

`tests/build_synth.py` builds a synthetic known-parity
subject (corpus, stub binary, fixtures, callee roots) under
`tests/synth/`; running the differ's `run`, `sentinel`,
`callee`, and `callee-sentinel` modes against it must agree
and pass all sentinel behaviours, and a planted end-state
divergence in the subject's walk map must be itemised as
exactly that field. This gate proves the promoted tool's
mechanics on a second subject with no title-specific code;
it does not re-prove the original title's verdicts (those
stand in the parity records).
