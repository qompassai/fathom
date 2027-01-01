---
name: ai-mcp-mcp-skill-over-mcp-async-run-fathom-game-pipeline
description: >-
  Compose fathom's game reverse-engineering pipeline end to end:
  census the game tree, extract per engine, decode the extracted
  payloads, and seal the run's evidence into a verified bundle —
  with the hand-off artefact and stop condition for each leg. The
  census/extraction leg is operated by
  ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games, decode
  classes by their own skills, and the bundle leg by
  ai-mcp-mcp-skill-over-mcp-async-prove-with-fathom; this skill is
  the composition none of them states. Use when a game title enters
  the RE pipeline and one lane must carry it from first census to
  sealed evidence. Trigger keywords: fathom game pipeline, census
  extract decode bundle, RE pipeline, end-to-end extraction.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  skill_kind: composition
  content_label: sfw
---

# Fathom game RE pipeline — census → extract → decode → bundle

> Composition skill (the P1 gap in this layer's composition
> census, 2026-12-19: the legs had procedures, the composition
> did not). Each leg names its operating skill, its hand-off
> artefact, its verification, and its stop condition. A leg that
> cannot verify does not hand off.

## Leg 0 — Intake before census

A title enters through the gate, not around it:
`ai-mcp-mcp-skill-over-mcp-async-operate-fathom-intake` (preflight
→ declare → screen) establishes the declared scope the pipeline
answers to. Corpus binaries are untrusted data outside the
isolated seat — inventory and hash, never execute, except in the
seat for named gaps under the estate's standing rules.

## Leg 1 — Census

**Operate:** `ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games`
(census surface) — `census_game_tree` first, then the per-engine
censuses the tree calls for (`census_audio_tree`,
`census_dialogue_tree`, `census_ui_tree`, engine inspectors).

**Mod layer (2026-12-19):** if the tree carries a
BepInEx mod layer (`winhttp.dll` + `doorstop_config.ini`
+ `BepInEx/core` at the root), `census_game_tree` has
already routed it — the manifest's `mod_layer` section
and the `bepinex_mod_layer` finding are part of this
leg's hand-off, and the layer is a reconciled class for
Leg 4's seal, not an unknown. For package-level study
(a package or a `plugins/` tree on its own), the
standalone forms are `census_bepinex_package` and
`plan_bepinex_plugins` (see the extract skill's BepInEx
section; mechanism reference: SPEC §10 of the BepInEx
clean-room programme). A mod-layer census refusal rides
in the manifest's `mod_layer.census_refused` and in
unknowns — named, never silently dropped.

**Hand-off artefact:** the census evidence envelopes + the
engine/format identification they support.

**Verify:** `session_info` first (catalog digest recorded — a
count without its catalog is not evidence); every format claim
the census makes is a claim to be diffed against independent
ground truth in Leg 2, not a fact yet.

**Stop:** census refuses or the tree is outside every configured
target root → fix the target/config, not the census.

## Leg 2 — Extraction

**Operate:** `ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games`
— the R2–R10 extraction surface per engine (Unity bundles,
Ren'Py/RGSS archives, Unreal pak/IoStore, GameMaker, XP3, …),
under that skill's deny-config pre-call checklist and output
confinement law.

**Hand-off artefact:** `manifest.json` with **every** outcome —
extracted / carved / skipped-budget / not-extracted. A manifest
that lists only successes is a failed leg.

**Verify:** the FR-06 reload-the-artefact rule — statistics are
computed from the artefact **reloaded from disk**, never from an
in-memory buffer (the 2026-12-19 blank-render lesson: the check
that never reloaded the file certified a blank; full form:
`references/verification-and-reconciliation.md` §3). Every format
claim from Leg 1 is diffed against what extraction actually
found; disagreements strike the census claim, dated, in the
record that carried it.

**Stop:** an outcome class the manifest cannot name, or a budget
skip on material the closure census will need → surface it; do
not paper over a skip.

## Leg 3 — Decode

**Operate:** the decode class the payload belongs to —
`ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata`
for MHY-packed IL2CPP metadata, `decode_fsb5` and the audio
family for FSB5, the texture/sprite decoders per format. A decode
class with no procedure skill yet is run as a per-tool call under
its folded family skill's section, with its output verified the
same way.

**Hand-off artefact:** decoded outputs + their manifests
(e.g. the packed-metadata decode's `decoded.json` + `manifest.json`
with its validation identities).

**Verify:** the decode's own identities (magic, self-consistency,
bijection checks — the packed-metadata skill's set is the model),
plus a corrupted-input control where the class supports one:
flip a byte, the decode must refuse and write nothing.

**Stop:** a validation identity fails → the decode is evidence
of a format misunderstanding, not a partial success. Record and
route back to Leg 1's claims.

## Leg 4 — Seal the evidence

**Operate:** `ai-mcp-mcp-skill-over-mcp-async-prove-with-fathom`
— `export_evidence_bundle` over the run's evidence envelopes
(census, extraction, decode), then `verify_evidence_bundle`
(digest check + subject re-hash) as the leg's own verification.

**Hand-off artefact:** the sealed bundle + its verify result.

**Verify:** bundle verifies; the bundle's subjects are the
artefacts the earlier legs actually produced (re-hash agrees).
Where the run supports reconstruction claims (a remake, a
clean-room rebuild), the proof flow in the same skill binds them
— bundle integrity never substitutes for claim verification.

**Stop:** bundle verify fails → the run is unsealed; find which
subject drifted before re-exporting.

## Async variant

Any leg whose call is task-shaped may be submitted and collected
across sessions under
`ai-mcp-mcp-skill-over-mcp-async-run-fathom-async-tasks`
(persistent HTTP instance, handle persisted, no re-discover on
collect). The pipeline's hand-off discipline is unchanged: the
collected payload is verified, not the status string.

## Leg 4.5 / closure — verification and reconciliation

Before the census is judged, the run's claims pass through
`references/verification-and-reconciliation.md`: the
claim-anchored verification table (every prior spec claim
re-checked against source, verdict CONFIRMED / CORRECTED /
COMPLETED / STRUCK with an exact file:line anchor), the
Addendum-A reconciliation (every claimed landing re-verified
against its record/commit of record, Rule-13 strikes in
place, the true residual line restated — never completeness
declared from the pass), the blank-render re-verification,
and the independent-reference differential check.

## What this pipeline feeds

The closure census (RE completeness contract): every artefact
class of the original reconciled to a disposition. The census
form of record is `references/closure-census-template.md` —
instantiated into the title's programme home at programme
start and filled as work lands, never reconstructed
afterwards. The pipeline produces the evidence; the census
is the separate act that judges it complete — and the word
"complete" is not available until the census, the clean-room
build, and native play all stand.

## Guardrails

- Preconditions: the title in hand entered through the intake gate (preflight, declare, screen) and its declared scope is established before the census leg runs — a title enters through the gate, not around it.
- Forbidden: executing corpus binaries outside the isolated seat — corpus binaries are untrusted data, inventory and hash only, except in the seat for named gaps under the estate's standing rules; handing off a leg whose verification failed — a leg that cannot verify does not hand off.
- Stop conditions: any leg's stop condition fires (census, extraction, decode, or bundle verification) — stop the pipeline at that leg and name it; later legs are not run on an unverified hand-off.
- Owner-escalation acts: admitting a title past the intake gate, and any §3-class determination, are Owner acts, never lane acts.

## Outputs

- Artefacts: the pipeline run of record — the census, the per-engine extracted payloads, the decoded readings, and the digest-sealed verified evidence bundle, with the hand-off artefact named at each leg.
- Homes: the calling lane's record home for the run record; extracted and decoded artefacts land in the destinations their own skills name.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: each leg's hand-off artefact verifies before the next leg starts; the final bundle verifies by digest before the run is reported sealed.
- Failure output: the tool's refusal verbatim, naming the target it failed on
