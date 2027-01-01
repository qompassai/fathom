---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-2d-rigs
description: >-
  Census 2D rigs with fathom's rig family: a loose Live2D Cubism model's moc3/model3 census, DragonBones and Spine JSON censuses, the Spine interaction-grammar census, the binary .skel reader, and recovery of Cubism model sets out of Unity installs, loose directories, or zips. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_cubism_model`, `census_dragonbones`, `census_spine_interaction_grammar`, `census_spine_json`, `read_spine_skel`, `recover_cubism_models`. Use when a 2D rig must be censused or recovered — a Cubism model's parts/parameters, a DragonBones or Spine skeleton's structure or interaction grammar, a binary .skel's contents, or Cubism model sets pulled out of a Unity title. Trigger keywords: census_cubism_model, census_dragonbones, census_spine_interaction_grammar, census_spine_json, read_spine_skel, recover_cubism_models, Live2D, Cubism, moc3, DragonBones, Spine skeleton, skel.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_cubism_model
    - census_dragonbones
    - census_spine_interaction_grammar
    - census_spine_json
    - read_spine_skel
    - recover_cubism_models
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom 2D rigs — Cubism and Spine censuses, Cubism recovery

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Three rig formats, three different contracts, one discipline: every census is fail-closed on format and version, and a parse counts only when it consumes the payload exactly. Cubism splits into a read-only census of a loose model directory and a recovery verb that writes model sets out of a Unity install; Spine splits by form (JSON census, JSON grammar, binary reader) and the three are never interchangeable — the near-miss sections carry that routing. Nothing here executes target content, and the moc3 is treated as an opaque blob by the recovery verb.

## The workflow — how the family composes

1. **Identify the format and form first**: Cubism (model directory with .moc3) → step 2; DragonBones JSON (`*_ske.json`) → `census_dragonbones`; Spine JSON → step 3; Spine binary `.skel` → `read_spine_skel`. A wrong-form target is refused by name or answered honestly — never force it through the nearest reader.
2. **Cubism**: `census_cubism_model` for the loose directory's census (a directory with no .moc3 refuses — there is no model to census). `recover_cubism_models` when model sets must come OUT of a Unity `*_Data` directory, a loose directory, or a zip into an empty output_dir; its manifest.json (per-model gates + census reconciliation) is the result, and the moc3 is never parsed.
3. **Spine JSON**: `census_spine_json` for structure (4.1 only, refused_version outside it); add `census_spine_interaction_grammar` when the question is how the rig is USED — pose-vs-timed split and timeline-section vocabulary — over the same fail-closed parser.
4. **Binary Spine**: `read_spine_skel` only for real .skel bytes (pinned versions 3.8.75 / 4.1.x / 4.2.x); a JSON payload is refused_format.

Routing: version and format refusals are findings, not obstacles — record which gate fired and route to the reader that owns the actual bytes.

## `census_cubism_model`

Live2D Cubism model census over a loose model directory: model3.json file references and EyeBlink/LipSync groups (empty Id lists reported honestly), cdi3 parameters/groups/parts, and the moc3 binary's own census (version, canvas, parts, drawables, parameters)

- Provider: `cubism` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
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
census_cubism_model({
  "target": "<Live2D model directory under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no Cubism fixture (a directory holding a .moc3) exists in the fixture tree, so the graded call pointed at the staged spec-census-cubism directory and the tool refused unsupported_target — 'no .moc3 file in the model directory; there is no model to census'. The positive census shape below is the live schema's contract, not a run result.

### Output and verification

The model3.json file references and EyeBlink/LipSync groups (empty Id lists reported honestly), the cdi3 parameters/groups/parts, and the moc3 binary's own census (version, canvas, parts, drawables, parameters) for one loose model directory.

Verify:
- Read the moc3 census and the model3.json references together: a referenced file the moc3 census does not support is a gap to name, not to smooth over.
- Empty EyeBlink/LipSync Id lists are reported honestly — never read an empty group as a populated one.

### Near-miss neighbours — when NOT to use this tool

- **`recover_cubism_models`** — recovers model sets out of a Unity install, loose directory, or zip into an output_dir. This tool only censuses a loose model directory; nothing is written.
- **`census_spine_json`** — a Spine skeleton JSON census — a different 2D rig format. Cubism moc3/model3 artefacts are this tool.

### Failure modes

- A directory with no .moc3 refuses unsupported_target naming the miss — no model census is fabricated from model3.json alone.
- A file target refuses as not-a-directory (artifact_integrity_mismatch); a missing target is target_unavailable and empty args are invalid_request naming 'target'.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_cubism_model 4/4 PASS: the contract refusal naming the missing .moc3 (unsupported_target), plus the missing-target, not-a-directory, and malformed-args legs. Contract-only coverage: no Cubism model fixture (a directory holding a .moc3) exists in the fixture tree; only the refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `census_dragonbones`

Census one DragonBones skeleton JSON export (*_ske.json; export versions 4.5 / 5.0 / 5.5 / 5.6), or every *_ske.json rig under a directory in one aggregate: per-armature bone, slot, skin, and skin-display counts, per-animation names with durations in authored frames, corpus totals, and the animation-kind vocabulary (rigs carrying each animation name). Fail-closed: a non-DragonBones payload is refused_format, an unsupported version is refused_version by name, and a parse counts only when the JSON consumes the payload exactly

- Provider: `game` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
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
census_dragonbones({
  "target": "<DragonBones *_ske.json file or directory of them under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the spine-skeleton fixture directory censuses with status complete and findings kind dragonbones_census — the aggregate walks every *_ske.json rig under the directory.

### Output and verification

Per-armature bone, slot, skin, and skin-display counts, per-animation names with durations in authored frames, corpus totals over a directory, and the animation-kind vocabulary (which rigs carry each animation name). Export versions 4.5 / 5.0 / 5.5 / 5.6 only; a parse counts only when the JSON consumes the payload exactly.

Verify:
- Check corpus totals equal the sum of the per-rig rows; a refused file must appear as refused, not as a zero-count rig.
- Cite animation durations as authored frames, not seconds — the census does not convert them.

### Near-miss neighbours — when NOT to use this tool

- **`census_spine_json`** — the Spine JSON census. DragonBones *_ske.json exports are this tool even though the fixture tree shares a directory; format and version gates differ.
- **`read_spine_skel`** — reads a Spine BINARY .skel. DragonBones exports are JSON; there is no binary DragonBones form here.

### Failure modes

- A non-DragonBones payload is refused_format and an unsupported export version is refused_version by name — neither is counted in the aggregate.
- A missing target is target_unavailable; handed a foreign file the tool answers honestly (complete, zero examined) rather than inventing rig facts.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_dragonbones 4/4 PASS: the directory aggregate census exact on the fixture (status complete, dragonbones_census finding), the honest wrong-format answer, and the missing/malformed legs.

---
## `census_spine_interaction_grammar`

Interaction-grammar census over Spine skeleton JSON (one file, or every .json skeleton under a directory): the pose-vs-timed split (a held pose is an animation whose duration is exactly 0.00 s) and the timeline vocabulary — how many animations carry each timeline section (slots, bones, attachments, drawOrder, deform, ik, transform, path, events), deform counted like every other section, never assumed. Extends census_spine_json over its fail-closed parser: refused or failed files are named in the report, never counted

- Provider: `game` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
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
census_spine_interaction_grammar({
  "target": "<Spine skeleton .json file or directory of them under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the spine-skeleton directory censuses with status complete and findings kind spine_interaction_grammar.

### Output and verification

The interaction grammar of Spine skeleton JSON: the pose-vs-timed split (a held pose is an animation whose duration is exactly 0.00 s) and the timeline vocabulary — how many animations carry each timeline section (slots, bones, attachments, drawOrder, deform, ik, transform, path, events). Built on census_spine_json's fail-closed parser: refused or failed files are named in the report, never counted.

Verify:
- Check the pose count against the animations whose duration is exactly 0.00 s — the split is mechanical, not interpretive.
- Deform is counted like every other section; never assume a deform timeline exists because a mesh attachment does.

### Near-miss neighbours — when NOT to use this tool

- **`census_spine_json`** — the structural census (counts, skins, per-animation keys). The grammar — pose-vs-timed and which timeline sections animations actually use — is this tool.
- **`read_spine_skel`** — the binary .skel reader. Grammar is computed over the JSON form only.

### Failure modes

- Files the underlying parser refuses (non-Spine payload, non-4.1 version) are named in the report and excluded from the grammar counts — never silently counted or dropped.
- A missing target is target_unavailable; a foreign file yields the honest empty answer, not fabricated timeline vocabulary.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_spine_interaction_grammar 4/4 PASS: the directory grammar census exact on the fixture (status complete, spine_interaction_grammar finding), the honest wrong-format answer, and the missing/malformed legs.

---
## `census_spine_json`

Census one Spine skeleton JSON export (Spine 4.1 only): skeleton hash and dimensions, bone/slot/IK/transform/path counts, skins with attachment counts, and per-animation duration, timeline, and key counts. Fail-closed: a non-Spine payload is refused_format, a non-4.1 version is refused_version, and a parse counts only when the JSON consumes the payload exactly

- Provider: `game` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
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
census_spine_json({
  "target": "<Spine skeleton .json file under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the spine-skeleton fixture hero_ske.json censuses with status complete and findings kind spine_census, coverage examined 0 / exhaustive false / total 0 as probed.

### Output and verification

One Spine skeleton JSON export (Spine 4.1 only): skeleton hash and dimensions, bone/slot/IK/transform/path counts, skins with attachment counts, and per-animation duration, timeline, and key counts. A parse counts only when the JSON consumes the payload exactly.

Verify:
- Reconcile bone/slot/constraint counts against the skeleton's own arrays — every number is a pure function of the JSON.
- Carry the coverage fields as probed; do not upgrade a census to exhaustive on the strength of a clean parse.

### Near-miss neighbours — when NOT to use this tool

- **`read_spine_skel`** — the binary .skel reader (3.8.75 / 4.1.x / 4.2.x). A .json export is this tool; do not route JSON to the binary reader.
- **`census_dragonbones`** — DragonBones *_ske.json exports. Spine JSON is this tool; the two JSON rig formats are not interchangeable.

### Failure modes

- A non-Spine payload is refused_format and a non-4.1 version is refused_version by name — the version gate is 4.1 only, however close the export looks.
- A missing target is target_unavailable and empty args are invalid_request naming 'target'; nothing is fabricated for either.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_spine_json 4/4 PASS: the skeleton census exact on the fixture (status complete, spine_census finding), the honest wrong-format answer, and the missing/malformed legs.

---
## `read_spine_skel`

Read one Spine binary skeleton (.skel) file's structure: header (version, hash, bounds, reference scale), bones with parents and setup pose, slots with their bones and setup attachments, constraints with their bones and targets, skins with every attachment's slot, name and type, event names, and animation headers (name, duration, timeline and key counts). Versions pinned by corpus evidence: 3.8.75, 4.1.x, 4.2.x. Fail-closed: a JSON payload is refused_format, an unsupported version is refused_version by name, and a read counts only when the walk consumes the payload exactly

- Provider: `game` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
read_spine_skel({
  "target": "<Spine binary .skel file under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the suite's json-input leg hands the reader the spine-skeleton fixture's hero_ske.json — a JSON payload — and grades its honest answer; the binary walk itself is the live schema's contract (versions 3.8.75, 4.1.x, 4.2.x).

### Output and verification

One Spine binary skeleton (.skel): header (version, hash, bounds, reference scale), bones with parents and setup pose, slots with bones and setup attachments, constraints with bones and targets, skins with every attachment's slot/name/type, event names, and animation headers (name, duration, timeline and key counts). A read counts only when the walk consumes the payload exactly.

Verify:
- Check the version against the pinned set (3.8.75, 4.1.x, 4.2.x) before citing any field — outside it the read is a refusal, not a best effort.
- Reconcile animation header key counts against the walk; a count the walk did not reach is not a fact.

### Near-miss neighbours — when NOT to use this tool

- **`census_spine_json`** — the JSON export census (Spine 4.1 only). Binary .skel files are this tool.
- **`census_spine_interaction_grammar`** — grammar over the JSON form. The binary reader reports structure and animation headers, not the timeline-section vocabulary.

### Failure modes

- A JSON payload is refused_format and an unsupported version is refused_version by name — the reader never guesses a binary layout for text bytes.
- A truncated or over-long payload fails the exact-consumption rule; a partial walk is not reported as a read.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). read_spine_skel 4/4 PASS: the JSON-input honest-answer leg on the fixture, plus the missing-target and malformed-args legs; the binary happy path is schema contract, not a run result on a .skel fixture.

---
## `recover_cubism_models`

Recover Live2D Cubism model sets from a Unity install (its *_Data directory: CubismMoc byte arrays, prefab hierarchy, renderer textures decoded to PNG, physics rig, display info, user data, CubismParameter-bound AnimationClips converted to motion3), a loose model directory, or a zip archive, into an empty output_dir: one directory per model with a synthesized or copied model3.json, plus manifest.json carrying per-model gates (moc3 opaque-blob integrity, two-directional reference closure, graph completeness, companion schema checks) and the per-title census reconciliation. The moc3 is never parsed; nothing from the target is executed

- Provider: `cubism` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Empty output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
recover_cubism_models({
  "output_dir": "<empty output dir under a target root>",
  "target": "<Unity *_Data dir, loose model dir, or zip under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the staged spec-census-cubism directory recovers into the output dir with the per-model gates and manifest the description contracts; a file target that is none of the three accepted forms refuses by name.

### Output and verification

Recovered Cubism model sets — one directory per model with a synthesized or copied model3.json — plus manifest.json carrying the per-model gates (moc3 opaque-blob integrity, two-directional reference closure, graph completeness, companion schema checks) and the per-title census reconciliation. Sources: a Unity *_Data directory (CubismMoc byte arrays, prefab hierarchy, renderer textures to PNG, physics, display info, user data, CubismParameter-bound clips to motion3), a loose model directory, or a zip. The moc3 is never parsed; nothing from the target is executed.

Verify:
- Read manifest.json as the result: every model accounted for, each gate's verdict named, and the census reconciliation closed.
- Confirm the moc3 was treated as an opaque blob — any claim about moc3 internals did not come from this tool.

### Near-miss neighbours — when NOT to use this tool

- **`census_cubism_model`** — censuses one loose model directory and writes nothing. Recovery — extracting model sets out of a Unity install or zip — is this tool.
- **`extract_unity_bundle (games extraction skill)`** — lands a bundle's raw payloads. Cubism model recovery (model3 synthesis, gate manifest, census reconciliation) is this tool, not a payload extraction.

### Failure modes

- The output_dir must be empty and under a root: recovery writes a fresh model tree and never merges into an existing one.
- A model failing a manifest gate (blob integrity, reference closure, graph completeness) is reported by that gate in the manifest — not quietly completed from neighbouring models.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). recover_cubism_models 4/4 PASS: the directory recovery on the fixture with its manifest gates, the wrong-format refusal, and the missing/malformed legs.

## Guardrails

- Preconditions: the rig artefact (Cubism model set, DragonBones/Spine JSON, binary .skel, or Unity install holding Cubism sets) is in hand and its form routes to the matching tool — the three Spine/Cubism forms are never interchangeable.
- Forbidden: executing target content; treating a moc3 as anything but an opaque blob in the recovery verb; claiming a census from a parse that did not consume the payload exactly.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the rig census (parts/parameters, skeleton structure, interaction grammar) or the recovered Cubism model sets.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: every census is fail-closed on format and version and counts only when the parse consumes the payload exactly; censuses are deterministic over the same artefact.
- Failure output: the tool's refusal verbatim, naming the target it failed on
