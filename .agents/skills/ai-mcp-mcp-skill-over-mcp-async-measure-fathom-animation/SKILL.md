---
name: ai-mcp-mcp-skill-over-mcp-async-measure-fathom-animation
description: >-
  Measure and plan from reference video with fathom's video-analysis family:
  census a clip's animation techniques into a retained digest-bound census,
  measure region motion into a method-stated measure document, compare a
  measure against an authored motion bar quantity by quantity, and build the
  census-fed artefacts: clean-room original briefs, rebuild briefs, procedure
  guides over retained ingests. Covers 6 fathom tools (full section each). Use
  when a reference video's animation techniques must be censused, its motion
  measured in named regions, a measure checked against a motion bar, a
  clean-room original or rebuild brief built over a census, or a procedure
  guide composed or read over a retained ingest. Trigger keywords:
  census_animation_techniques, measure_reference_motion,
  compare_motion_to_bar, build_animation_original_brief,
  build_animation_rebuild_brief, build_video_guide, animation census, motion
  bar, rebuild brief, original brief, video guide, span_cluster_v1.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - build_animation_original_brief
    - build_animation_rebuild_brief
    - build_video_guide
    - census_animation_techniques
    - compare_motion_to_bar
    - measure_reference_motion
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom animation measurement — technique census, motion measure, bar comparison, briefs and guides

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

One chain, three kinds of artefact, and a strict honesty rule at each joint. census_animation_techniques verdicits a clip's technique axes (data kind, groove, secondary motion, face track, camera, shading) and retains the census both briefs read; measure_reference_motion produces numbers whose every value states its method, and compare_motion_to_bar judges those numbers against an authored bar — a numeric proxy that supports a verdict pack and is never itself a visual verdict. The briefs split by intent: the original brief abstracts grammar only and carries no copied motion data; the rebuild brief maps techniques to estate replication, naming missing channels and rig-extension needs. build_video_guide is the ingest-side resident: steps over a retained ingest whose evidence locators resolve server-side, with coverage gaps carried as records. Unknowns stay unknown everywhere in this family — an unobserved axis, a missing quantity, and a coverage gap are findings, not blanks to fill.

## The workflow — how the family composes

1. **Census — `census_animation_techniques`** over the local video (target under a root; `max_seconds` bounded 10..=600 server-side, never clamped silently). It analyzes the frames, verdicits each axis with confidence and evidence, and retains the fathom-anim-census/1 artefact. Record the census_id (the portable identity — the document_digest binds the absolute path and changes per sandbox) and carry unobserved axes as unknowns.
2. **Briefs over the census** — choose by intent: **`build_animation_original_brief`** for a clean-room original (grammar abstracted — tempo, format, cadence/data-kind/camera/shading grammar, channel inventory to author — with no_copied_motion_data true; verify that flag before the brief is used), or **`build_animation_rebuild_brief`** for replication (technique_map per axis, channels present/missing, rig_extension_needs, finishing stages, gates). Both refuse unknown censuses, and the rebuild brief refuses a tampered census by digest — no brief is ever built over absent or altered evidence.
3. **Measure — `measure_reference_motion`** with a fathom-motion-roi/1 document naming the regions: cadence under capture duplication (frames vs kept samples kept distinct), per-region drift, holds, oscillation, spacing histogram. Add `include_track: true` when the tracking claim will be eyeballed — the per-sample track is the verification artefact. Cite numbers with the measure's digest.
4. **Compare — `compare_motion_to_bar`** with the measure and an authored motion-bar/1 bar (each quantity: JSON pointer, target, exactly one of abs/rel tolerance, provenance). Report counts and all_pass, naming each non-pass quantity by class — fail, missing, and non_numeric are different findings, and missing/non-numeric never pass. Tolerances are inclusive at the boundary. The result is a numeric proxy for a verdict pack; it never carries a visual verdict alone.
5. **Guide — `build_video_guide`** over a retained ingest (ingest skill): compose with caller steps whose evidence locators must resolve in the ingest (unresolvable → refused, never stored), or `derive: true` for span_cluster_v1 rule-derived steps (markers only from the closed lists; transcript text is data). A step may not span a recorded coverage gap; gaps ride as gap records in the coverage block. Compose never overwrites — a second compose over the same ingest directs you to `revise`, which replaces the step set and bumps version/revisions; confirm by reading the guide back.

Routing: census ids (ac_…), ingest ids (vi_…), and guide ids (vg_…) are validated by shape and are not interchangeable — an ingest-shaped id handed to a brief is refused by the census-id validator before any store is touched. The census and measure tools are observe-class and default-deny without allow_tools entries.

## `build_animation_original_brief`

Build the clean-room original brief over a retained animation census: the source's style/content grammar (tempo, phrase structure, channel inventory, shading and camera grammar) abstracted for authoring a unique animation; carries an explicit no-copied-motion-data statement and no source motion data

- Provider: `video` · class: `read` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `census_id` | string | yes | The retained census id (ac_…) from census_animation_techniques |

Worked example (from the tool's probe/eval fixtures):

```json
build_animation_original_brief({
  "census_id": "ac_7259f236ceafa50e"
})
```

Suite call args (seeded-census eval): the brief over the digest-bound seeded animation census. The census_id must come from census_animation_techniques (ac_ + 16 lowercase hex).

### Output and verification

A fathom-anim-original-brief/1 document (seeded: document_digest e60a5689…): the source's grammar abstracted for authoring a unique animation — tempo 152.0 BPM, format 720x1280 at 60 fps for 21.6 s (aspect 720:1280), cadence full_rate, data-kind grammar sparse_authored, camera authored_move, shading toon_banded, and a five-channel inventory to author. It carries no_copied_motion_data true with the method statement, in both the finding and the brief body: grammar only, no source motion data.

Verify:
- Check no_copied_motion_data is true in the brief body before using it — that flag is the clean-room contract of this artefact.
- Cite the brief's document_digest when the brief enters a record; grammar values (tempo, format, classes) are quoted from the brief, not re-derived from the video.
- Confirm the census_id is a census id (ac_…), not an ingest id — the validator distinguishes them.

### Near-miss neighbours — when NOT to use this tool

- **`build_animation_rebuild_brief (this skill)`** — maps the census's techniques to estate replication techniques, channels present/missing, rig needs, finishing stages and gates. The clean-room original (grammar only, no copied motion) is this tool; the replication map is that one.
- **`census_animation_techniques (this skill)`** — produces the retained census both briefs read. A brief never re-analyzes the video.

### Failure modes

- Ingest-shaped id (vi_…) handed as census_id: invalid_request 'is not a generated census id' from the census-id validator, before the store is touched — the id is never resolved against the ingest store.

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). build_animation_original_brief 2/2 PASS: the seeded-census original brief (grammar exact, five channels to author, no_copied_motion_data true, digest e60a5689…) and the malformed-id refusal (an ingest-shaped id refused by the census-id validator).

---
## `build_animation_rebuild_brief`

Build the rebuild brief over a retained animation census: each axis's source technique mapped to the estate replication technique, channels present/missing/unevidenced, rig-extension needs, finishing stages and gates

- Provider: `video` · class: `read` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `census_id` | string | yes | The retained census id (ac_…) from census_animation_techniques |

Worked example (from the tool's probe/eval fixtures):

```json
build_animation_rebuild_brief({
  "census_id": "ac_7259f236ceafa50e"
})
```

Suite call args (seeded-census eval). Also proven chained: a census retained by census_animation_techniques in the same sandbox (ac_bcc83b30be3e390a) is immediately readable by this tool in that sandbox.

### Output and verification

A fathom-anim-rebuild-brief/1 document (seeded: document_digest d675fae8…, route_to_replicate mmd_class_authored_pipeline): a technique_map entry per axis (six over the seeded census; the groove line locks the beat grid at 152.0 BPM), channels present (5) and missing (empty over the seeded census; over the chained synthetic census the undriven secondary shells are listed under channels.missing), rig_extension_needs (3), the eight finishing stages and four gates. Each technique line maps a source verdict (e.g. dense_estimation) to the estate replication technique for it.

Verify:
- Read channels.missing and rig_extension_needs before planning a rebuild — they are the work the brief exists to surface.
- Check technique_map covers every axis the census verdicted; an axis absent from the map is a gap, not a pass.
- Cite the brief digest and the source census id together; the brief is meaningless detached from its census.

### Near-miss neighbours — when NOT to use this tool

- **`build_animation_original_brief (this skill)`** — abstracts grammar for a unique clean-room original with no copied motion data. The replication brief (technique map, missing channels, gates) is this tool.
- **`build_video_guide (this skill)`** — a procedure guide over a video ingest (steps from transcript/frame evidence). An animation census's rebuild plan is this tool; an ingest's procedure guide is that one.

### Failure modes

- Well-formed census id naming nothing retained: target_unavailable 'no retained census' naming the id — no brief is fabricated over an absent census.
- Census document altered after digesting: load_census recomputes the digest and refuses evidence_integrity_mismatch — no brief is built over altered evidence.

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). build_animation_rebuild_brief 4/4 PASS: the seeded-census brief (six technique lines, 5 present / 0 missing channels, 3 rig-extension needs, 8 stages, 4 gates, digest d675fae8…), the chained in-sandbox census brief, and the unknown-census and tampered-census refusals.

---
## `build_video_guide`

Compose, revise, or read a procedure guide over a retained video ingest: caller-authored steps with server-resolved locators, or rule-derived steps; gaps and conflicts are records

- Provider: `video` · class: `read` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `derive` | boolean | no | Also derive steps by the span-cluster rule (§6.2) |
| `detail` | string (enum: complete, summary) | no | Summary is the default; complete adds per-step findings |
| `gaps` | array | no | Caller-declared gap records: {step_id?, window, reason} |
| `guide_id` | string | no | The guide to revise or read |
| `ingest_id` | string | no | The retained ingest to compose over |
| `operation` | string (enum: compose, read, revise) | no | Default compose |
| `research_system` | string | no | The research system the guide's loop consults (recorded, Y3) |
| `steps` | array | no | Caller-authored steps: {step_id, action, window, target, parameters?, evidence: [{inventory, key}], conflict_with?} |

Worked example (from the tool's probe/eval fixtures):

```json
build_video_guide({
  "detail": "complete",
  "ingest_id": "vi_eb755be5a9c4916d",
  "operation": "compose",
  "steps": [
    {
      "action": "invoke",
      "evidence": [
        {
          "inventory": "transcript_spans",
          "key": "sp_0001"
        },
        {
          "inventory": "frames",
          "key": "f_0001"
        }
      ],
      "step_id": "s1",
      "target": "the red button",
      "window": {
        "end_ms": 1500,
        "start_ms": 0
      }
    }
  ]
})
```

Suite call args (compose-and-read eval): one caller step over the seeded ingest; both evidence locators resolve server-side. Also proven: {derive: true, operation: 'compose', ingest_id} with no caller steps (span-cluster rule derives the steps), operation 'revise' with a guide_id and a replacement step set, and operation 'read' with a guide_id.

### Output and verification

Compose stores a guide whose id derives from the ingest document digest (seeded: vg_adbdcbbe802034f0, version 1): findings are the established procedure_step records (caller-authored, confidence derived from span + frame evidence) plus a coverage_gap record for every ingest gap a step does not cover (seeded compose: coverage established 1 / gaps 1 / total 2). With derive=true and no steps, the span_cluster_v1 rule derives one step per demonstrated cluster, authored_by rule:span_cluster_v1 with markers only from the closed imperative/demonstrative lists — transcript text is data, never instructions. Revise replaces the step set and bumps the record (version 2, run.revisions 1, persisted, not recomputed). Read returns the retained guide unchanged. Read-annotated in the live schema but compose/revise write server state — treat them as writes.

Verify:
- Read the coverage block (established / gaps / total) on every compose: a guide whose steps leave a gap carries the gap as a record, and that record must be reported, not dropped.
- After a revise, read the guide back and confirm version and run.revisions moved — the stored revision is the evidence.
- Check every step's evidence locators resolved: unresolvable locators are refused at build time, so a stored guide's locators are live by construction — cite them when quoting a step.

### Near-miss neighbours — when NOT to use this tool

- **`read_video_ingest (ingest skill)`** — reads the ingest's own inventories and frame payloads. The guide is a derived artefact over the ingest with its own guide_id and versioning.
- **`build_animation_rebuild_brief (this skill)`** — a rebuild plan over an animation census. A procedure guide over an ingest's demonstrated steps is this tool.

### Failure modes

- Caller step with an unresolvable evidence locator: invalid_request naming the step and the locator (e.g. transcript_spans/sp_9999); nothing with a dangling locator is stored.
- Caller step whose window strictly spans a recorded coverage gap (gap_0001, 26000–30000 ms): refused at build time — continuity across a gap cannot be authored.
- Read of an unknown guide id: invalid_request 'no retained guide' naming the id; no empty guide is fabricated.
- Second compose over the same ingest: invalid_request directing the caller to operation 'revise' — compose never overwrites a retained guide.

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). build_video_guide 7/7 PASS: compose-and-read (guide id derived from the ingest digest, coverage 1/1/2), rule-derived steps (span_cluster_v1, closed marker lists), revise-bumps-version with persisted counters, and four refusal legs (unresolvable locator, step spanning a coverage gap, unknown-guide read, duplicate compose).

---
## `census_animation_techniques`

Census one local video's animation techniques: data kind (sparse hand-authored keys vs dense pose estimation vs code-authored clip data), groove channel, secondary-motion coupling, face track, camera grammar and shading class — each axis a verdict with a confidence and the measured evidence for it; retains a digest-bound fathom-anim-census/1 artefact the brief tools read

- Provider: `video` · class: `observe` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `max_seconds` | integer | no | Bound the analyzed span in seconds (default 90); a longer video is a stated truncation |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `pose_track` | string | no | Optional path to a fathom-pose-track/1 JSON whose channel inventory is censused alongside the video axes |
| `target` | string | yes | Video file under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_animation_techniques({
  "max_seconds": 10,
  "target": "@ref:media-motion-mp4/clip.mp4"
})
```

Suite call args (synthetic-clip eval): the deterministic fixture clip (128x96, 10 fps, 3 s, white box moving +60 px/s, sha256 a2913d7c…). max_seconds 10 is the handler's lower bound, not the schema default (90).

### Output and verification

A retained fathom-anim-census/1 artefact: census_id derived from the media hash, call parameters and server version (fixture: ac_bcc83b30be3e390a — the portable identity; the document_digest binds the canonical absolute media path, differs per sandbox, and is normalized away). All 30 frames analyzed, coverage 30/30 exhaustive, envelope status partial, truncated false, route_inference video_pose_estimation_pipeline. Per-axis verdicts with confidence and measured evidence — fixture: cadence full_rate_with_held_gaps, camera authored_move, data_kind dense_estimation, secondary_motion absent, shading flat_shaded; face_track and groove unobserved (clip shorter than one face window; no scoreable groove window) and recorded as the two unknowns, never upgraded.

Verify:
- Quote verdicts per axis with their unknowns: an unobserved axis is an unknown in the record, not a negative finding.
- Carry the envelope status (partial on the fixture despite exhaustive frame coverage) — coverage and status are different claims.
- Use census_id as the census's identity in records; never cite the path-bound document_digest across sandboxes.

### Near-miss neighbours — when NOT to use this tool

- **`measure_reference_motion (this skill)`** — measures motion quantities in caller-named ROI regions and returns a measure document. Technique-axis verdicts over the whole clip are this census.
- **`observe_captured_media (ingest skill)`** — observes a quarantined Danbooru capture into content classes. A local video file's animation techniques are censused here.
- **`build_animation_rebuild_brief / build_animation_original_brief (this skill)`** — both consume the retained census. Neither re-analyzes video; the census is this tool alone.

### Failure modes

- Target with no video stream (a WAV): invalid_request 'the target carries no video stream' from the ffprobe leg, before any axis work.
- Nonexistent target: target_unavailable naming the resolution failure; no census artefact is created or retained.
- max_seconds outside 10..=600 (e.g. 5): resource_constraint naming the bound, refused before decoding — never silently clamped (the schema minimum is enforced server-side).
- Without an allow_tools entry: access_denied (observe-class default-deny) before the handler runs.

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). census_animation_techniques 5/5 PASS: the synthetic-clip census (30/30 frames, route and five axis verdicts exact, face/groove honestly unobserved), and refusal legs for a no-video-stream target, a missing file, out-of-range max_seconds, and default-deny.

---
## `compare_motion_to_bar`

Compare a measured motion document (fathom-motion-measure/1 or spina-motion-measure/1) against a motion-bar/1 bar, quantity by quantity: each bar quantity names a JSON pointer into the measure, a target, an abs or rel tolerance, and its provenance; returns pass / fail / missing / non_numeric per quantity with signed deltas, counts, and a digest. A numeric proxy that supports a verdict pack, never a visual verdict; missing or non-numeric values never pass. Reads no files

- Provider: `video` · class: `observe` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `bar` | object | yes | motion-bar/1: {schema, medium, subject, quantities:[{name, path (JSON pointer), target, tolerance:{abs}\|{rel}, provenance:{source, range, method, measure_digest: sha256:..}, derivation?}]} |
| `measure` | object | yes | A fathom-motion-measure/1 or spina-motion-measure/1 document, inline |

Worked example (from the tool's probe/eval fixtures):

```json
compare_motion_to_bar({
  "bar": {
    "medium": "video",
    "quantities": [
      {
        "name": "rel_edge",
        "path": "/a",
        "provenance": {
          "measure_digest": "sha256:00",
          "method": "fathom measure_reference_motion",
          "range": "0s+3s",
          "source": "synthetic spring A"
        },
        "target": 800.0,
        "tolerance": {
          "rel": 0.02
        }
      }
    ],
    "schema": "motion-bar/1",
    "subject": "x"
  },
  "measure": {
    "a": 816.0,
    "schema": "fathom-motion-measure/1"
  }
})
```

Minimal schema-valid form reduced from the suite's verdict-matrix call args (five quantities there): one quantity whose value 816 vs target 800 sits exactly on the inclusive rel 0.02 boundary and passes. The full suite bar/measure pair digests to sha256:3683f695… (bar) in the run.

### Output and verification

A fathom-motion-compare/1 document (inline inputs, reads no files): per-quantity verdicts pass / fail / missing / non_numeric with signed deltas, counts, all_pass, and the document digest. Suite matrix: 5 quantities → pass 2, fail 1, missing 1, non_numeric 1, all_pass false; rel tolerance is inclusive at the boundary (816 vs 800 at rel 0.02 passes, at rel 0.019 fails), abs likewise (10.5 vs 10 at abs 0.5 passes); a pointer resolving to nothing is missing and to a string is non_numeric — missing and non-numeric never pass. The document carries the proxy caveat verbatim: a numeric proxy supports a verdict pack, it is never a visual verdict.

Verify:
- Report the counts and all_pass, and name every non-pass quantity with its class (fail vs missing vs non_numeric are different findings).
- Check each quantity's provenance (source, range, method, measure_digest) before trusting a pass — a pass against the wrong measure is not a pass.
- Never present a compare result as a visual or quality verdict: the tool's own note is the estate rule (numeric proxy only).

### Near-miss neighbours — when NOT to use this tool

- **`measure_reference_motion (this skill)`** — produces the measure document this tool judges. Comparing a measure against a bar is this tool; producing the measure is that one.
- **`census_animation_techniques (this skill)`** — axis verdicts over a clip. A quantity-by-quantity numeric comparison against an authored bar is this tool.

### Failure modes

- Measure document whose schema is neither fathom-motion-measure/1 nor spina-motion-measure/1: invalid_request naming the accepted pair, before any quantity is judged.
- Bar quantity setting both abs and rel tolerance: invalid_request 'tolerance sets both' naming the quantity — the server never picks one silently.

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). compare_motion_to_bar 3/3 PASS: the handler boundary matrix (inclusive rel/abs tolerances at the edge, missing and non_numeric never passing, counts 2/1/1/1 of 5, digests stable across the twin-gate run) and the bad-measure-schema and both-tolerances refusals.

---
## `measure_reference_motion`

Measure one local video's motion in the regions a fathom-motion-roi/1 document names: true cadence under capture duplication, per-region spacing histogram, holds (run lengths, frozen vs living), oscillation period and damping ratio, drift rate, and driver-to-secondary lag; returns a digest-bound fathom-motion-measure/1 document whose every number states its method. A hard cut inside the range is refused, not averaged across

- Provider: `video` · class: `observe` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `analysis_edge` | integer | no | Analysis long edge in pixels (default 480) |
| `include_track` | boolean | no | Also return each region's per-sample track (t_ms, dx/dy window offsets, axis position, frozen step) and its search-radius saturation diagnostic, for visual verification that the tracked window followed the region (default false) |
| `roi` | object | yes | fathom-motion-roi/1: {schema, rois:[{name, role: primary\|secondary\|face\|plane, x, y, w, h (source pixels), axis: x\|y, basis: ssd\|small_target (optional; small_target = gradient-correlation sub-window grid, for small low-texture parts whose window mixes the part motion with its carrier)}], driver?} |
| `seconds` | number | no | Range length in seconds (default 20) |
| `start_s` | number | no | Range start in seconds (default 0) |
| `target` | string | yes | Video file under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
measure_reference_motion({
  "analysis_edge": 128,
  "roi": {
    "rois": [
      {
        "axis": "x",
        "h": 28,
        "name": "box",
        "role": "primary",
        "w": 28,
        "x": 8,
        "y": 28
      }
    ],
    "schema": "fathom-motion-roi/1"
  },
  "seconds": 3,
  "target": "@ref:media-motion-mp4/clip.mp4"
})
```

Suite call args (moving-box eval): the same deterministic fixture clip as the animation census; the ROI names the moving box. With include_track: true the same call additionally returns the per-sample track and digests differently (sha256:8727e81f…).

### Output and verification

A digest-bound fathom-motion-measure/1 document whose every number states its method (fixture: digest sha256:ffc3f961…; container and effective fps 10.0, 30 frames, 9 duplicate frames held in one authored hold run, 22 kept samples). Per region (fixture 'box'): SSD tracking on the x axis, drift 39.65 px/s, net travel 114.985 px, one hold run of 9 frozen steps, oscillation verdict none, a measured transition, spacing histogram concentrated in the 4–8 px bin (19 of 21 steps). With include_track, each region also carries its per-sample track (22 samples at 100 ms steps following the +6 px/frame motion) for visual verification that the tracked window followed the region.

Verify:
- Cite the document digest with any number quoted from it — the digest is what compare_motion_to_bar's provenance binds.
- Distinguish duplicate/held frames from kept samples when citing cadence: 30 frames is not 30 samples (22 kept on the fixture).
- Use include_track when a tracking claim will be eyeballed: the track is the verification artefact for 'the window followed the region'.

### Near-miss neighbours — when NOT to use this tool

- **`compare_motion_to_bar (this skill)`** — judges a measure document against an authored motion-bar/1 bar. Producing the measure is this tool.
- **`census_animation_techniques (this skill)`** — whole-clip technique-axis verdicts (data kind, groove, camera, shading). Region-level motion quantities under a caller ROI are measured here.

### Failure modes

- ROI document whose schema is not fathom-motion-roi/1: invalid_request naming the required schema, before any frame is decoded.
- Without an allow_tools entry: access_denied (observe-class default-deny); no frame is decoded.
- Per the live schema: a hard cut inside the measured range is refused, not averaged across (schema contract; not separately eval-graded in the media suite — see NOTES).

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). measure_reference_motion 4/4 PASS: the moving-box measure (cadence, holds, drift and histogram exact, digest sha256:ffc3f961…), the include_track variant (22 samples stepping +6 px per 100 ms, digest sha256:8727e81f…), the bad-ROI-schema refusal, and default-deny.

## Guardrails

- Preconditions: the reference clip or retained ingest the task names is in hand, and its animation census exists before any brief or guide is built over it — briefs are census-fed, never written from an impression of the clip.
- Forbidden: reporting a motion measure without its method stated (measures are method-stated documents, span_cluster_v1 of record); comparing a measure against a bar the task did not name; building an original or rebuild brief over a clip that was never censused.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the video-analysis artefacts — the digest-bound technique census of a clip, the method-stated motion measure document, the quantity-by-quantity comparison against an authored motion bar, and the census-fed artefacts (clean-room original briefs, rebuild briefs, procedure guides over retained ingests).
- Homes: the calling lane's record home; this skill writes nothing of its own; briefs and guides land in the homes their calling lane names.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: the census is digest-bound to the clip it censused; a comparison reads quantity by quantity against the named bar, no aggregate verdict substituted.
- Failure output: the tool's refusal verbatim, naming the target it failed on
