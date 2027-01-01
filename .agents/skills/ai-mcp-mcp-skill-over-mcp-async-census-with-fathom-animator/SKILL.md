---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-animator
description: >-
  Census Unity animation control and game UI construction with fathom: AnimatorController topology over extracted YAML, the state-grain AnimatorController census over bundles/SerializedFiles with clip binding resolution, and the cross-engine UI-tree census. Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_animator_graph`, `census_animator_states`, `census_ui_tree`. Use when an AnimatorController's topology, parameters, transitions, or clip bindings must be censused, or a game tree's UI construction (screens, plugins, web UI) must be inventoried with its limits named. Trigger keywords: census_animator_graph, census_animator_states, census_ui_tree, AnimatorController, state machine, clip binding, UI tree, Ren'Py screens, RPG Maker plugins.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_animator_graph
    - census_animator_states
    - census_ui_tree
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom animator & UI census — AnimatorControllers and game UI trees

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two AnimatorController censuses at two grains and two input forms — topology over extracted YAML artefacts (census_animator_graph) versus state-grain over the packed bundles/SerializedFiles themselves (census_animator_states) — plus the UI-tree census, which reads how a tree builds its UI across Ren'Py, RPG Maker, and Electron/NW.js families and names the engines it cannot read (uGUI, UMG) as limits in the evidence. The family's honesty rule is shared: dangling transitions, undecodable controllers, and unresolved clip pointers are named in the result, never silently emptied.

## The workflow — how the family composes

1. **Match the input form**: extracted Unity YAML directory → `census_animator_graph` (topology counted by serialised class; dangling destinations named). Bundles / SerializedFiles → `census_animator_states` (parameters with defaults, layers, transitions with conditions, clip bindings resolved through the clip table; override controllers with their base + clip pairs). Handing one tool the other's input refuses by name — accept the refusal as the routing signal.
2. **Read the reconciliation, not just the counts**: unresolved clip pointers and undecodable controllers are named rows. A census whose reconciliation names gaps is a complete result; presenting it as a clean graph is the failure.
3. **`census_ui_tree`** for the UI question over a whole tree: Ren'Py screens from .rpy, RPG Maker from js/plugins.js + the Window_*/Sprite_* class census, Electron/NW.js by framework fingerprints. Carry its partial status and the named uGUI/UMG limits into the record — they bound the claim.

Cross-reference: media-object counts for the same data directory live in the games census skill (`census_unity_media_objects`); AnimationClip curve documents are the extraction family's `extract_unity_payloads`. Neither is restated here.

## `census_animator_graph`

Unity AnimatorController topology census over a directory of extracted Unity YAML artefacts: controllers and override controllers, states, state machines, and transitions counted mechanically by serialised class; a transition whose destination state or machine fileID names nothing in its file is reported dangling, by name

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
census_animator_graph({
  "target": "<directory of extracted Unity YAML artefacts under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the unity-data-dir Fixture_Data target censuses with status complete and findings kind animator_graph_census, coverage examined 0 / exhaustive false / total 0 as probed.

### Output and verification

Unity AnimatorController topology over extracted Unity YAML: controllers and override controllers, states, state machines, and transitions counted mechanically by serialised class. A transition whose destination state or machine fileID names nothing in its file is reported dangling, by name.

Verify:
- Reconcile the class counts against the YAML documents — the counts are mechanical by serialised class.
- Read the dangling list before drawing the graph: it is part of the census, not an error appendix.

### Near-miss neighbours — when NOT to use this tool

- **`census_animator_states`** — the state-grain census over bundles/SerializedFiles (parameters, conditions, clip bindings). Topology over extracted YAML is this tool.
- **`census_unity_media_objects (games census skill)`** — counts the media objects incl. AnimationClips in a *_Data dir. Controller topology is this tool.

### Failure modes

- The target is a directory of extracted YAML: handed a file it refuses target_unavailable naming that it is not a directory — packed bundles are census_animator_states' input, not this one's.
- Dangling transitions are reported by name; a graph with dangling destinations is never summarised as fully connected.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_animator_graph 4/4 PASS: the topology census on the fixture (status complete, animator_graph_census finding), the not-a-directory refusal, and the missing/malformed legs.

---
## `census_animator_states`

Unity AnimatorController state-grain census over a target of bundles / SerializedFiles: per controller, parameters with defaults, layers, state machines with their states, every transition with its conditions, and clip bindings resolved through the controller's clip table to named AnimationClips; override controllers report their base controller and clip override pairs. A controller whose packed form does not decode is refused by name, and every clip pointer that resolves to nothing (or to a non-clip) is named in the reconciliation — never silently emptied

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
| `output_dir` | string | no | Directory the census document is written to as animator-state-census.json; omit to receive the document inline |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_animator_states({
  "target": "<bundles / SerializedFiles target under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the unity-data-dir Fixture_Data target censuses with status complete and findings kind animator_state_census as probed.

### Output and verification

State-grain AnimatorController census over bundles/SerializedFiles: per controller — parameters with defaults, layers, state machines with their states, every transition with its conditions, and clip bindings resolved through the controller's clip table to named AnimationClips. Override controllers report their base controller and clip override pairs.

Verify:
- Reconcile clip bindings against the controller's clip table: resolved-to-named-clip or named-unresolved, with nothing in between.
- Read override pairs with their base controller; an override without its base named is an incomplete row.

### Near-miss neighbours — when NOT to use this tool

- **`census_animator_graph`** — topology over extracted YAML artefacts. The packed-form state census with clip resolution is this tool.
- **`extract_unity_payloads (games extraction skill)`** — writes AnimationClip curve documents. The controller census — parameters, conditions, bindings — is this tool and writes nothing.

### Failure modes

- A controller whose packed form does not decode is refused by name — never silently emptied out of the census.
- Every clip pointer resolving to nothing (or to a non-clip) is named in the reconciliation; a target with no readable SerializedFiles refuses invalid_request.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_animator_states 4/4 PASS: the state census on the fixture (status complete, animator_state_census finding), the no-readable-SerializedFiles refusal, and the missing/malformed legs.

---
## `census_ui_tree`

Census how a game tree builds its UI: Ren'Py screen definitions with widget structure from .rpy sources, the RPG Maker plugin list (js/plugins.js) plus Window_*/ Sprite_* class census, and the Electron/NW.js HTML/CSS/JS census with framework fingerprints. Unity uGUI and Unreal UMG limits are named in the evidence, not papered over

- Provider: `ui` · class: `observe` ·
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
census_ui_tree({
  "target": "<game tree under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the godot-project fixture censuses with status partial and findings kind ui — the partial is the honest shape where an engine family's UI limits are named in the evidence.

### Output and verification

How a game tree builds its UI: Ren'Py screen definitions with widget structure from .rpy sources, the RPG Maker plugin list (js/plugins.js) plus the Window_*/Sprite_* class census, and the Electron/NW.js HTML/CSS/JS census with framework fingerprints. Unity uGUI and Unreal UMG limits are named in the evidence, not papered over.

Verify:
- Carry the partial status and the named engine limits into any record — they bound what the census established.
- Check RPG Maker claims against js/plugins.js and the class census, not against plugin filenames alone.

### Near-miss neighbours — when NOT to use this tool

- **`census_web_tree`** — the web-tree census (entry documents, script/style inventories). A tree's UI construction across Ren'Py/RPG Maker/Electron families is this tool.
- **`census_html5_shell`** — the shell/payload-family census of an HTML5 tree. Its UI layer specifically is this tool.

### Failure modes

- Engines whose UI the census cannot read (uGUI, UMG) are named limits in the evidence — never reported as 'no UI found'.
- A missing target is target_unavailable; a foreign file yields the honest partial answer rather than invented widget facts.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_ui_tree 4/4 PASS: the UI census on the Godot fixture (status partial, ui finding, limits named in evidence), the honest wrong-format answer, and the missing/malformed legs.

## Guardrails

- Preconditions: the AnimatorController artefacts are in hand in the form the chosen tool reads (extracted YAML for the graph census; bundles/SerializedFiles for the state-grain census) and the grain is chosen deliberately.
- Forbidden: silently emptying dangling transitions, undecodable controllers, or unresolved clip pointers — they are named in the result; claiming UI construction for engines the census names as limits (uGUI, UMG).
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the AnimatorController census (topology, parameters, transitions, clip bindings) and the UI-tree census with its named limits.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: census results are deterministic over the same artefacts; unresolved pointers are counted and named, never dropped.
- Failure output: the tool's refusal verbatim, naming the target it failed on
