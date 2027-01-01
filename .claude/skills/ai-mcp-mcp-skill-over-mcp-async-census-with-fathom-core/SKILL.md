---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-core
description: >-
  The core profile's three read primitives: server identity and catalog digest, the combined Python+JS application census, and byte-level artifact comparison. Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `session_info`, `census_combined_app`, `compare_artifacts`. Use when a lane must confirm which fathom it is talking to before citing any count, census a Python application with a built JS frontend as one app, or establish whether two artifacts are byte-identical. Trigger keywords: session_info, census_combined_app, compare_artifacts, catalog digest, combined census, byte equality, RECOVERED, INFERRED, two-evidence rule, planted control, read-only census instrument.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - session_info
    - census_combined_app
    - compare_artifacts
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom core census — identity, combined-app census, artifact comparison

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The spine's read primitives. `session_info` is the first call of any fathom session that will cite numbers: counts from memory are not evidence, and the catalog digest is how a later reader knows which catalog a census came from.

## `session_info`

Server identity, catalog digest, and tool availability

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

No arguments. Call with an empty object `{}`.

Worked example (from the tool's probe/eval fixtures):

```json
session_info({})
```

Probe (2026-12-19, core profile): returned product `fathom`, source_revision `f54526a7…-dirty`, catalog_digest `f835ae39…`, tool_profile `core`, and exactly the 17 core tools with class/provider/availability each.

### Output and verification

A bespoke identity object (not the findings envelope): `product`, `source_revision`, `catalog_digest`, `state_dir`, `target_roots` (a count), `tool_profile`, `allow_tools`, and `tools[]` with name, description, class, provider, availability, and input schema per tool. The catalog digest is profile-dependent — the core and full digests differ.

Verify:
- Record the catalog_digest beside any count you cite from the session; a later reader re-runs session_info and compares digests before trusting the count.
- Check each needed tool's `availability` in the tools array before planning a call around it.

### Near-miss neighbours — when NOT to use this tool

- **`census_combined_app`** — session_info reports the server's identity, catalog digest, and tool availability — it censuses the SERVER, not a target. For a census of an application, use census_combined_app or the games-pack censuses.
- **`tools/list (protocol call)`** — tools/list gives the raw catalog; session_info adds the catalog digest, source revision, state dir, target-root count, and per-tool availability in one evidence-shaped answer. Cite counts from session_info, not from memory.

### Failure modes

- Unknown arguments are silently ignored (probed: `{"bogus":1}` returned the same success envelope) — a mistyped argument never errors here, so do not use this tool to test argument shapes.
- A tool listed as unavailable (e.g. `not_implemented`) is listed deliberately and refuses at call time; presence in the list is not a promise of function.

### Proof

Proof: fathom eval suite core.json (fathom-evals/1.1), RUN 2026-12-19 against 0.9.9 — 44 evals, 41 PASS, 3 FAIL kept as contract findings (primo mirror evals/suites/core.json, branch pax/fathom-evals-20261219; results evals/results/2026-12-19-0.9.9-core.json). session_info 3/3 PASS.

---
## `census_combined_app`

Combined census of a Python application with a built JavaScript frontend: the Python tree census, the JS bundle census of each detected frontend root, and the seam between them — template-to-bundle references, shared static-asset manifests, and API routes joined across both sides

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_combined_app({
  "detail": "summary",
  "target": "<app dir under a target root>"
})
```

Probe (2026-12-19): a 4-file fixture app (Flask main.py with one route, package.json, static/bundle.js calling the route, a template referencing the bundle) returned status `partial`, coverage 4/4 exhaustive, findings `python_app_census`, `js_bundle_census` ×2, `combined_app_seam`, and one unknown — bundle.js carries no source map, so its original sources are uncensused. Partial was the honest verdict.

### Output and verification

The standard evidence envelope: `coverage{examined, exhaustive, total}`, findings (`python_app_census`, one `js_bundle_census` per detected frontend root, `combined_app_seam` joining template-to-bundle references, shared static-asset manifests, and API routes across both sides), and `unknowns[]`. `detail:summary` returns facts digests instead of full facts; `page`/`page_size` page the findings array (default 50).

Verify:
- Check `coverage.exhaustive` and read every entry in `unknowns[]` before citing a count — a `partial` status with named unknowns is a bounded claim, not a complete census.
- Cross-check the seam finding against the app itself: the routes the seam claims should exist on both the Python and JS sides.

### Near-miss neighbours — when NOT to use this tool

- **`census_js_bundle (js pack)`** — the battery's T12 lesson: asked for the JS bundle only, census_combined_app is the near-miss — it censuses the whole app. Use census_js_bundle for bundle-only questions; census_combined_app when the Python↔JS seam is the subject.
- **`census_game_tree (games pack)`** — for game trees, not Python+JS applications. A combined-app census of a game directory answers the wrong question.

### Failure modes

- Missing `target` → `invalid_request`: "argument 'target' is required and must be a string" (probed verbatim).
- A target outside every configured target root is refused as unresolvable; fix the target or the config, not the call.
- Generated JS without source maps caps the census at `partial` with a named unknown — the tool reports the ceiling rather than inventing sources.

### Proof

Proof: fathom eval suite core.json (fathom-evals/1.1), RUN 2026-12-19 against 0.9.9 — 44 evals, 41 PASS, 3 FAIL kept as contract findings (primo mirror evals/suites/core.json, branch pax/fathom-evals-20261219; results evals/results/2026-12-19-0.9.9-core.json). census_combined_app 4/6 — the 2 FAILs are kept contract findings F3 (summary locations) and F4 (exhaustive-overclaim) against the census's own claims.

---
## `compare_artifacts`

Compare two artifacts: identity, sizes, and byte equality

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `a` | string | yes | — |
| `b` | string | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
compare_artifacts({
  "a": "<file A under a target root>",
  "b": "<file B under a target root>"
})
```

Probe (2026-12-19): identical 24-byte pair → `identical_bytes:true`, `size_delta_bytes:0`, per-side sha256 equal (`30aa3619…`); same-length differing pair → `identical_bytes:false` with differing sha256. Size equality alone proved nothing — the hash decided.

### Output and verification

Standard envelope, status `complete`, one `comparison` finding whose facts carry per-side `{path, sha256, size_bytes}`, `identical_bytes`, and `size_delta_bytes`.

Verify:
- Read `identical_bytes`, never just the sizes: the probe's differing pair had identical length and `size_delta_bytes:0`.
- The per-side sha256 values can be re-derived with any sha256 tool — the finding is independently checkable.

### Near-miss neighbours — when NOT to use this tool

- **`verify_evidence_bundle`** — bundle verification checks a bundle's digest and re-hashes its subjects; compare_artifacts answers the narrower question — are these two files byte-identical — with per-side sha256 and sizes.
- **`scan_model_artifact / scan_gguf_artifact`** — the scans judge safety/admissibility and return gate verdicts; they do not compare two artifacts against each other.

### Failure modes

- Missing either argument → `invalid_request` naming the missing argument (probed verbatim for `b`).
- An unresolvable path is a call error, not a `false` result — a comparison that could not read both sides never reports inequality.

### Proof

Proof: fathom eval suite core.json (fathom-evals/1.1), RUN 2026-12-19 against 0.9.9 — 44 evals, 41 PASS, 3 FAIL kept as contract findings (primo mirror evals/suites/core.json, branch pax/fathom-evals-20261219; results evals/results/2026-12-19-0.9.9-core.json). compare_artifacts 6/6 PASS.

---
## RE promotion discipline — two evidences, planted controls, read-only census instruments

Not a tool: the discipline that governs when a census result may be *promoted* — a recovered command or mechanism stated as fact, or a census instrument's output believed. Three rules, each with the failure it exists to prevent. (Folded 2026-12-20 from the Hypnosis2 fathom record and the BepInEx seat trial; sources: `hypnosis2-re-20261201/FATHOM-RECORD.md` §§1–5, `retroactive-foldback-20261219/sections/lane-c-hypnosis-trio.md` §3, `bepinex-trial-20261206/RECORD.md`.)

### 1. The two-evidence rule — RECOVERED vs INFERRED, labelled honestly

A recovered commandId or mechanism is **RECOVERED** only with BOTH evidences: a dispatch-site observation AND at least one corpus occurrence whose behaviour matches. One side alone = **INFERRED**; neither = **UNKNOWN**. Every claim in a census record carries its class, and no row is promoted on one-sided evidence, however strong the one side reads.

- Instance (the failure this prevents): the Hypnosis2 choice grammar — 296 commands across 33 scripts, every commandId corpus-evidenced, and the record still classes **22/22 commandIds INFERRED, 0 RECOVERED**, because the dispatch-side observation was outstanding. Corpus frequency, closed-set key matches, and operand-shape consistency are corpus evidence only; they never substitute for the dispatch site.
- When the second evidence lands, promote in a dated addendum — do not rewrite the original table in place.

### 2. Planted-control scoring — score predictions before census output is trusted

Before reading material not yet inspected, pre-register predictions about what the census will show, in a file, then score them mechanically over the full corpus. Report the score in the census record as **clean passes vs informative failures** — the Hypnosis2 run scored **0 clean / 3 informative**: a partial opener rule (narrative episodes only), a failed adjacency prediction that *discovered* the 120→802 shop pairing, and a mixed choice-chain rule that forced the embedded/standalone distinction. A failed prediction that refines the model is the control earning its keep; an unscored prediction is not a control at all. Nothing in the census rests on an unscored prediction, and the corrections the scoring produces are folded into the census in the same act.

### 3. Read-only-by-construction — the census-instrument method

A live census instrument (a dump plugin riding a running title) is believed only when its read-only character is enforced three ways:

1. **By construction** — the source calls only getter APIs; its sole writes are `System.IO` writes to its own output directory.
2. **By audit** — the source is grepped against a fixed mutation-token list (`SetBlendShapeWeight`, `SetActive`, `Instantiate`, `Destroy(`, `.name =`, `LoadScene`, transform setters, `SetParent`, `Play(`, `SetTrigger`, …): the census instrument scores **0 hits**. The one deliberate mutator is a *separate* control plugin, never the census instrument itself.
3. **By outcome** — an after-run hash manifest of the censused copy shows **0 shipped files changed or removed** (BepInEx trial, Mono arm: 212 files before → 247 after, the 35 additions all instrument/output files).

**PlantControl instance — prove the dump reads state before its output is believed:** the separate control plugin set blendshape index 0 (`Heels`, statically pinned at 100.0) to the distinctive value **37.5** on every SkinnedMeshRenderer whose mesh is `BunnyAkali_Stockings`, and renamed one target GameObject. Baseline run: 44 such instances, **0** at 37.5. Plant run: **44/44 at exactly 37.5**, and the planted name occurs exactly once in the plant dump, zero times in the baseline dump and the static census — the diff-of-diffs is exactly the planted set and nothing else. Had the dump missed a state known to be there, the dump would not be evidence; it did not miss. Run the plant *before* the census output enters any record, and state the instrument's boundary with the result (the trial's IL2CPP arm is proven on metadata v27.1 only — one title, per-title verification required, never assumed infrastructure).

## Guardrails

- Preconditions: session_info has been called first in any session that will cite fathom numbers — counts from memory are not evidence.
- Forbidden: citing a count without the catalog digest that identifies which catalog produced it; promoting a finding on one evidence where the two-evidence rule applies; treating compare_artifacts as anything but byte-level.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the session identity + catalog digest, the combined Python+JS application census, and byte-level artifact comparison verdicts.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: identity and digest are read live per session; comparison is byte-exact and re-runnable; planted controls in the eval suite are caught by the same procedure.
- Failure output: the tool's refusal verbatim, naming the target it failed on
