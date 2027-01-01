---
name: ai-mcp-mcp-skill-over-mcp-async-analyze-fathom-art-media
description: >-
  Analyse still art with fathom's art pack: the measured style spec (palette
  clusters, grade, shading model), the deterministic media census whose
  colour-zone evidence feeds hand-animation readings, the register reading
  itself (always partial — a still cannot determine timing), and the
  deterministic palette remap. apply_style_via_lumen is contract-only in the
  proven suite: its lumen bridge is unprovisioned in the eval environment, its
  happy path claimed nowhere. Covers 5 fathom tools (full section each). Use
  when an image's style must be measured (palette, grade, shading), a still
  media file censused deterministically, a still's hand-animation register and
  implied accent tracks discerned from census evidence, or an image remapped
  onto a fixed or measured palette with a verifiable output hash. Trigger
  keywords: analyze_art_style, apply_style_via_lumen, census_media_file,
  discern_hand_animation, remap_palette, style spec, hand animation discern,
  palette remap, ART-F1.
allowed-tools: Read Grep Glob Bash Write Edit
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the art pack tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - analyze_art_style
    - apply_style_via_lumen
    - census_media_file
    - discern_hand_animation
    - remap_palette
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom art & media analysis — style spec, media census, hand-animation reading, palette remap

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Four proven instruments and one gated bridge, in dependency order. `census_media_file` is the evidence layer: format from bytes, dimensions, hash, the 256w measures, tonal steps, and the colour-zone register evidence — deterministic, same bytes same census. `analyze_art_style` builds the style spec (palette/grade/shading) over the same bytes. `discern_hand_animation` consumes census evidence — from a target or handed the census object directly — and returns a register reading whose status is always partial, because timing is the named thing a still cannot give. `remap_palette` is the family's one proven write: a native, deterministic remap whose output hash is its verification. `apply_style_via_lumen` stands apart: execute-class, bridge-dependent, and proven only in its fail-closed contracts — the workflow below routes around it honestly.

## The workflow — how the family composes

1. **`census_media_file` first** when the file's identity or evidence is in question: format from bytes (a .jpg name holding PNG bytes censuses as png, format_matches_extension false), hash, dimensions, register evidence. Every later number in this family is checked against this census's subject hash.
2. **`analyze_art_style`** for the style spec: palette clusters with coverage, grade statistics, shading model. Honesty rules travel with the numbers — achromatic hue is null, uniform contrast is exactly 0.0.
3. **`discern_hand_animation`** for the animation reading: pass the target, or the step-1 census object (mutually exclusive — both is a refusal, and a flat census missing a field refuses naming the field rather than zero-filling). Quote the register WITH its rule branch; keep doctrine-implied and measured tracks separate; carry status partial and the timing unknowns into any plan.
4. **`remap_palette`** for the write (execute-class: allow_tools entry required): exactly one palette source — the explicit #RRGGBB list or palette_from's measured palette — a bare .png output name, and the output_sha256 re-verified against the written file. Read mapped/unmapped mode-aware (finding ART-F1: nearest counts already-member pixels as unmapped; exact counts members as mapped).
5. **`apply_style_via_lumen` — contract only**: before planning on it, confirm the serving config allowlists a lumen program (allow_programs) AND the tool (allow_tools). In the proven environment neither holds for the bridge: the call fail-closes access_denied before target validation, and that refusal is the graded contract — never report it as a grading, and route palette-level work to remap_palette instead.

Stop conditions: a non-image target refuses execution_failure at every read tool in this family — format is bytes, never the file name; a missing target refuses target_unavailable. Neither is retried under a renamed copy.

## `analyze_art_style`

Measured style spec of an image or GIF: palette, grade statistics, shading model, animation timing grammar, sheet geometry

- Provider: `art` · class: `read` ·
  profile packs: `art` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `palette_colors` | integer | no | Palette clusters to extract (default 8) |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
analyze_art_style({
  "target": "@ref:art-palette-4x4/palette.png",
  "palette_colors": 4
})
```

Suite eval call args (art suite, analyze_art_style__palette-4x4, RUN 2026-12-19, probe-art): the 4x4 fixture holds red/green/blue/white at 4 px each (81 B, sha256 f8c8f478…). Fixtures by gen_art.py, twin-generation verified. Further positive evals cover the 2x2 solid #804020 and the 4x1 grayscale gradient.

### Output and verification

Status complete with four findings, all pure functions of the target bytes: artwork (format from bytes, dimensions, frame count — png 4x4, 1 frame), palette (unique_colors and sampled count, clusters in order with coverage — the fixture's #0000FF/#00FF00/#FF0000/#FFFFFF at 0.25 each), grade (mean_lightness 0.625, mean_saturation 0.75, mean_hue_deg 123.69, contrast 0.498 on the fixture), and shading (model — 'flat' on the fixture — edge_density, alpha_fraction). Honesty rules: an achromatic image reports mean_hue_deg null (never a fabricated number) with contrast 1.0 across a full black-to-white span; a uniform image reports contrast exactly 0.0. palette_colors defaults to 8, schema bound 1..=16. Read-class.

Verify:
- Check subject sha256/size against the fixture or file analysed — every value is a function of those bytes.
- A null mean_hue_deg is the correct reading for an achromatic image; never substitute 0.
- Keep the four findings separate when citing: palette clusters, grade statistics, and the shading model answer different questions.

### Near-miss neighbours — when NOT to use this tool

- **`census_media_file (this skill)`** — the still-media census: format-vs-extension, dimensions, hash, the 256w downscale measures, tonal steps, and the colour-zone register evidence. The style spec (palette clusters, grade, shading model, sheet/timing grammar) is this tool.
- **`discern_hand_animation (this skill)`** — reads a still's animation register and implied accent tracks from census evidence. Measured style facts are this tool; the animation reading is that one.

### Failure modes

- Missing target: whole-call target_unavailable — no style spec is fabricated for an unreadable file.
- Non-image bytes in an image-named file: execution_failure 'cannot identify image format: The image format could not be determined' — format is read from bytes, never the name, and no palette is invented.
- palette_colors outside 1..=16 (e.g. 99): invalid_request "argument 'palette_colors' must be 1..=16" before any analysis runs.

### Proof

Proof: fathom eval suite art.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 36/36 PASS (primo mirror `evals/suites/art.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-art.json`). analyze_art_style 6/6 PASS: the 4-colour palette/grade/shading values are exact against the fixture, the solid and gradient contracts hold (contrast 0.0 uniform; hue null achromatic), and missing / non-image / out-of-range inputs each refuse by name..

---
## `apply_style_via_lumen`

Grade an image with lumen's style engine (stdio MCP style_apply) and verify the output against an optional reference style spec

- Provider: `art` · class: `execute` ·
  profile packs: `art` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `lumen_program` | string | yes | Lumen binary name; must be in allow_programs |
| `output` | string | yes | Output file name (.png), written under the state dir |
| `preset` | string | yes | Lumen style preset name (see lumen style_list) |
| `reference` | string | no | Optional art target whose style spec the output is verified against |
| `strength` | number | no | Grade strength (default 1.0) |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
apply_style_via_lumen({
  "target": "@ref:art-palette-4x4/palette.png",
  "lumen_program": "lumen",
  "output": "styled.png",
  "preset": "warm"
})
```

Suite eval call args (art suite, apply_style_via_lumen__contract-lumen-not-allowlisted, RUN 2026-12-19): the args are schema-valid, but the eval grades the REFUSAL contract, not a styled output — see output and proof. No positive (happy-path) eval exists for this tool.

### Output and verification

CONTRACT ONLY — no happy path is proven. The suite's environment-bound exemption stands: the eval runner sandbox has no allow_programs, so with the tool itself allowlisted the call fail-closes with access_denied "lumen program 'lumen' is not in allow_programs" (remediation naming allow_programs) BEFORE any target validation or grading — missing and non-image targets return the identical refusal, and no styled output is produced. The schema describes the intended act (grade the target image with lumen's style_apply under a named preset, write a bare .png output under the state dir, optionally verify against a reference style spec), but no run in the suite exercised it: nothing in this skill claims what a successful grading returns.

Verify:
- An access_denied naming allow_programs is the fail-closed contract working, not a grading result — never report it as a styled output or a style verdict.
- Before planning on this tool, check the serving config actually allowlists a lumen program; the suite environment does not.
- Argument validation precedes the bridge check: a malformed output name refuses invalid_request even while the bridge is unprovisioned.

### Near-miss neighbours — when NOT to use this tool

- **`remap_palette (this skill)`** — the native, deterministic palette remap — no external engine, fully proven by the suite. A palette-level restyle is that tool; a lumen preset grading is this one (when provisioned).
- **`analyze_art_style (this skill)`** — measures a style spec from an image; it applies nothing. The optional reference verification input to this tool is a spec of that kind.

### Failure modes

- Bridge unprovisioned: access_denied naming allow_programs, before target validation — the graded contract in the eval environment.
- Default-deny: execute-class — without an operator allow_tools naming it, access_denied naming the default-deny policy, before the lumen bridge is even consulted.
- Output not a bare .png name ('styled.jpg'): invalid_request "output 'styled.jpg' must be a bare .png file name" — validation precedes the allowlist check, so this refusal fires even in the unprovisioned environment.

### Proof

Proof: fathom eval suite art.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 36/36 PASS (primo mirror `evals/suites/art.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-art.json`). apply_style_via_lumen 3/3 PASS: REFUSAL-CONTRACT ONLY: the three PASS evals grade the fail-closed contracts — access_denied naming allow_programs when the bridge is unprovisioned, the execute-class default-deny, and the bare-.png output-name validation firing before the bridge check. The happy path is EXEMPT (lumen not provisioned in the runner sandbox) and is not claimed anywhere in this skill..

---
## `census_media_file`

Census one image file (PNG, JPEG, or GIF, identified by its bytes, never its name): real format against the declared extension, dimensions, SHA-256, and the still-media census — unique colours and mean gradient at the standard 256 px downscale, tonal distribution and band steps, palette anchors, shading model, and the colour-zone evidence (blush, specular, hair mass) a hand-animation reading is built from. Deterministic: the same bytes always produce the same census

- Provider: `art` · class: `read` ·
  profile packs: `art` (and `full`)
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
census_media_file({
  "target": "@ref:art-palette-4x4/palette.png"
})
```

Suite eval call args (art suite, census_media_file__palette-4x4, RUN 2026-12-19, probe-art): the same 4x4 four-colour fixture the style analyser uses. A detail='summary' eval (SPEC 6.1 view) is also in the set.

### Output and verification

Four findings, deterministic (same bytes, same census): media_census (real format identified from BYTES against the declared extension with format_matches_extension, dimensions, sha256/size), the 256 px-downscale measures (unique_colours_256w 4 and mean_gradient_256w 56.67 on the fixture; exactly 85.0 on the 4x1 gradient — its known per-step delta), tonal (model 'flat', tonal steps with shadow/highlight split), palette anchors, and the colour-zone register evidence (blush_load 0.25 / specular_share 0.25 / hair_mass_share 0 on the fixture) that discern_hand_animation consumes. The misnamed-extension contract is explicit: genuine PNG bytes in photo.jpg census as format png, declared_extension jpg, format_matches_extension false. With detail='summary', every finding returns kind + confidence + a 64-hex facts_digest with facts absent, and the view block records 4 of 4 findings. Read-class.

Verify:
- Compare media_census sha256/size to the file's known bytes before citing any measure.
- Cite format from the census, never from the file name — the misnamed fixture is the standing counterexample.
- The register evidence is an input to a reading, not a reading: the register verdict belongs to discern_hand_animation.

### Near-miss neighbours — when NOT to use this tool

- **`analyze_art_style (this skill)`** — the style spec: palette clusters with coverage, grade statistics, shading model. This tool is the media census and register evidence underneath it.
- **`discern_hand_animation (this skill)`** — consumes this census (as target or as the census object) and returns the register reading. The census itself discerns nothing.

### Failure modes

- Missing target: target_unavailable — no census is fabricated for an unreadable file.
- Non-image bytes in an image-named file: execution_failure 'cannot identify image format' — the census never trusts the extension.

### Proof

Proof: fathom eval suite art.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 36/36 PASS (primo mirror `evals/suites/art.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-art.json`). census_media_file 6/6 PASS: the fixture measures are exact (unique_colours_256w 4, mean_gradient_256w 56.67; gradient 85.0), the misnamed-extension contract identifies PNG bytes in a .jpg name, the summary view digests all 4 findings, and missing / non-image inputs refuse by name..

---
## `discern_hand_animation`

Discern how to hand-animate one still: the expression-register state it sits in (neutral_warm / flustered / overwhelmed, or undetermined) read from colour-zone evidence under a stated rule, the accent tracks it implies (blink, breath, expression travel, hair strands, specular/tear), the shading depth a drawn reproduction must hold against the family floor, and the named gaps a still cannot determine (timing, phases, travel path). Accepts a target file or the census envelope of census_media_file. Discerns and reports; generates nothing

- Provider: `art` · class: `read` ·
  profile packs: `art` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `census` | object | no | The census_media_file evidence envelope, or a flat object carrying the census fields; mutually exclusive with target |
| `target` | string | no | Path under a configured target root; mutually exclusive with census |

Worked example (from the tool's probe/eval fixtures):

```json
discern_hand_animation({
  "target": "@ref:art-palette-4x4/palette.png"
})
```

Suite eval call args (art suite, discern_hand_animation__palette-target, RUN 2026-12-19, probe-art): the 4-colour fixture. The set also proves the gradient (undetermined) case and the census-object input form, whose full census argument is long; the target form shown here is the primary route.

### Output and verification

A reading, never a generation. Findings: the expression-register state read from the census colour-zone evidence under the tool's stated rule (fixture: blush_load 0.25 >= 0.05 -> 'overwhelmed'; the achromatic gradient fires no branch -> honestly 'undetermined'), the implied accent tracks split by basis — blink/breath implied by doctrine, expression_travel + specular_tear measured (specular >= 0.001), hair_strands NOT implied when hair mass is 0 — the shading depth a drawn reproduction must hold (the fixture still sits below the family floor: 4 unique colours vs the 12000 floor), and the measured mean gradient carried into the shading-depth finding (85.0 on the gradient). Status is ALWAYS partial for a still: exactly 5 named unknowns on the fixture, headed by cadence_and_timing — a still cannot determine timing, and the tool says so instead of fabricating a complete reading. Two input forms, mutually exclusive: target (a still file) or census (the census_media_file envelope or a flat object carrying its fields); the census form reproduces the target form's reading exactly on the same evidence. Read-class.

Verify:
- Quote the register WITH its rule branch (which evidence fired it) — 'undetermined' is a valid, citable result.
- Keep doctrine-implied and measured tracks separate when reporting accent tracks.
- Carry status partial and the named unknowns (cadence_and_timing first) into any plan built on the reading; a still-based reading never grounds a timing claim.

### Near-miss neighbours — when NOT to use this tool

- **`census_media_file (this skill)`** — produces the colour-zone evidence (blush/specular/hair mass, gradient, tonal steps) this reading is built from. Evidence is that tool; the register reading is this one.
- **`analyze_art_style (this skill)`** — the measured style spec (palette/grade/shading). It states no register and implies no animation tracks.

### Failure modes

- Both inputs supplied: invalid_request "arguments 'target' and 'census' are mutually exclusive" — the two forms are never silently merged. Neither supplied: invalid_request "one of 'target' or 'census' is required" — no input is defaulted.
- Flat census object missing a required field: invalid_request naming the first missing field (probed: 'alpha_fraction') — partial census evidence is never silently zero-filled.
- Missing target: target_unavailable — no register is discerned from a nonexistent file. Non-image bytes: execution_failure 'cannot identify image format' before any register rule is applied.

### Proof

Proof: fathom eval suite art.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 36/36 PASS (primo mirror `evals/suites/art.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-art.json`). discern_hand_animation 8/8 PASS: the fixture reads 'overwhelmed' under the stated blush rule with the correct measured/doctrine track split and the family-floor finding, the gradient reads honestly 'undetermined', the census-object form reproduces the target form, and the both/neither/missing-field input contracts plus missing/non-image targets each refuse by name. Status partial with named timing unknowns in every positive case..

---
## `remap_palette`

Native deterministic palette remap of an image (nearest or exact) to a supplied palette or another asset's measured palette

- Provider: `art` · class: `execute` ·
  profile packs: `art` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `mode` | string (enum: exact, nearest) | no | Default nearest |
| `output` | string | yes | Output file name (.png), written under the state dir |
| `palette` | array | no | #RRGGBB entries (1..=256); mutually exclusive with palette_from |
| `palette_from` | string | no | Art target whose measured palette to use |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
remap_palette({
  "target": "@ref:art-palette-4x4/palette.png",
  "output": "remapped.png",
  "palette": [
    "#000000",
    "#FFFFFF"
  ],
  "mode": "nearest"
})
```

Suite eval call args (art suite, remap_palette__nearest-bw, RUN 2026-12-19, probe-art): nearest-mode remap of the 4-colour fixture onto black/white. The set also proves exact mode (full palette 16/0; non-member palette 0/4 with output still written) and the palette_from form.

### Output and verification

A deterministic PNG written under the state art-output dir (bare .png output name only) plus the remap record: output_sha256 and size (nearest-B/W fixture output 13781e33…, 130 B), mode, the palette echoed in order, and mapped / unmapped / alpha_skipped counts that account for every pixel (12 + 4 = 16 on the fixture). Exact mode leaves non-member pixels unchanged and counts them unmapped (solid fixture onto B/W: mapped 0 / unmapped 4, output still written and hashed). palette_from measures the named asset's palette (the 4-colour fixture's [#0000FF,#00FF00,#FF0000,#FFFFFF]) and remaps onto it. FINDING ART-F1 (recorded in the suite, not smoothed over): the mapped/unmapped counts are defined inconsistently across modes — nearest counts already-member pixels as unmapped (the fixture's 4 unmapped are its white members), exact counts members as mapped (16/0 with the full palette); the limitation text defines unmapped only for exact mode. Assertions record probed behaviour. Execute-class, default-deny: an allow_tools entry is required.

Verify:
- Re-hash the output PNG and compare with output_sha256 — determinism makes the hash the result.
- Check mapped + unmapped + alpha_skipped accounts for every pixel of the target.
- Read mapped/unmapped counts mode-aware (ART-F1): in nearest mode, already-member pixels count as unmapped; do not compare counts across modes naively.

### Near-miss neighbours — when NOT to use this tool

- **`apply_style_via_lumen (this skill)`** — grades with lumen's preset engine (contract-only in the suite). A palette remap — exact or nearest, native and deterministic — is this tool.
- **`analyze_art_style (this skill)`** — measures a palette from an image (and supplies palette_from's measured palette). It writes nothing.

### Failure modes

- No palette source: invalid_request "one of 'palette' or 'palette_from' is required" — no default palette is invented. Both sources: invalid_request 'give exactly one of …' — neither is silently preferred.
- Malformed palette entry: invalid_request naming the entry ('not-a-color') — never coerced or dropped. Empty palette: invalid_request 'palette must list 1..=256 colors, got 0'.
- Output not a bare .png name ('x.jpg'): invalid_request naming the rule — outputs cannot escape the state art-output dir or change format by name.
- Default-deny: without an allow_tools entry, access_denied 'tool remap_palette is execute-class and default-deny' and nothing is written.
- Missing target: target_unavailable, no output. Non-image bytes: execution_failure 'cannot identify image format', nothing remapped.

### Proof

Proof: fathom eval suite art.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 36/36 PASS (primo mirror `evals/suites/art.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-art.json`). remap_palette 12/12 PASS: nearest and exact remaps are byte-deterministic (output SHA-256s re-verified by the twin gate), exact-mode non-members are left unchanged yet still produce a hashed output, palette_from measures and echoes the source palette, and the seven refusal contracts (palette source, entry, size, output name, default-deny, missing, non-image) each refuse by name — with finding ART-F1's cross-mode count inconsistency recorded, not hidden..

## Guardrails

- Preconditions: the target still or media file is in hand and the fathom surface is live; a register reading is always partial — a still cannot determine timing, and no reading claims otherwise.
- Forbidden: claiming the apply_style_via_lumen happy path (contract-only in the proven suite; its lumen bridge is unprovisioned in the eval environment); presenting a palette remap whose output hash was not verified.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or an input is missing / non-image / out of range — the tools refuse by name and the refusal is the result.
- Owner-escalation acts: none in the read path; any write into a lumen pipeline through this family follows that pipeline's own authorization.

## Outputs

- Artefacts: the measured style spec (palette clusters, grade, shading model), the deterministic media census, the hand-animation register reading, and the remapped image where a remap is run.
- Homes: the calling lane's record home; this skill writes nothing of its own.
- Formats: the fathom tools' own result shapes; a remap carries its verifiable output hash.
- Verification: census and remap outputs are deterministic — the same input reproduces the same census and the same output hash; the eval suite's fixture values are exact.
- Failure output: the tool's refusal verbatim (missing / non-image / out-of-range), naming the input that failed.
