---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-meshes
description: >-
  Inspect 3D models with fathom's mesh family: the pack-level GLB rig census, the measured glTF geometry census, the glTF model census, the VRM census and humanoid verification, and the native FBX binary census. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_glb_rigpack`, `census_gltf_geometry`, `census_vrm`, `inspect_fbx_binary`, `inspect_gltf_model`, `verify_vrm_humanoid`. Use when a glTF, GLB, VRM, or FBX binary model must be inspected — its structure, its measured geometry, a directory's rig population, a VRM's expressions/springs/meta, or a humanoid mapping's correctness. Trigger keywords: census_glb_rigpack, census_gltf_geometry, census_vrm, inspect_fbx_binary, inspect_gltf_model, verify_vrm_humanoid, glTF, GLB, VRM, humanoid, FBX binary, manifold.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_glb_rigpack
    - census_gltf_geometry
    - census_vrm
    - inspect_fbx_binary
    - inspect_gltf_model
    - verify_vrm_humanoid
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom meshes — glTF/VRM/FBX inspection and geometry

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

One model can be asked four different questions here, and each tool answers exactly one: structure (inspect_gltf_model — buffers never decoded), measured geometry (census_gltf_geometry — accessors decoded, single-buffer only), rig population over a directory (census_glb_rigpack), and VRM extension facts with their own verification verb (census_vrm / verify_vrm_humanoid). FBX binary has its own native census; the Blender-backend route lives in the projects family and is a different instrument. Claims never migrate between tools: geometry measures are not in the structural census, and a verification reports — it never cures.

## The workflow — how the family composes

1. **Pick the question first**: structure → `inspect_gltf_model`; measured geometry → `census_gltf_geometry`; many rigs at once → `census_glb_rigpack`; VRM facts → `census_vrm`; a humanoid mapping judged → `verify_vrm_humanoid`; FBX binary → `inspect_fbx_binary`.
2. **Geometry discipline**: `census_gltf_geometry` only censuses single-buffer (GLB-carried) files — external or data-URI buffers refuse by name. Do not approximate the refused model's geometry from its JSON.
3. **VRM discipline**: census first (mapping as data, meta licence block verbatim with its recognised-terms classification — an unrecognised licence claim is refused, never defaulted), then `verify_vrm_humanoid` for the mapping judged against node names. Non-standard expression presets are findings, not failures; the verifier reports and never cures.
4. **FBX discipline**: the native census carries header version and node-name counts only — property payloads are skipped, never interpreted. A full scene census of an FBX is the Blender-backend tool in the projects family, a different route with a backend to configure.

Every count in this family is a pure function of the target bytes; reconcile rows against totals before citing either.

## `census_glb_rigpack`

Pack-level GLB rig census over a directory of glTF 2.0 binary models: per GLB, skin count with per-skin joint counts, mesh and node counts, morph-target total, and per-animation name, channel count, and clip duration from sampler time-accessor min/max. Fail-closed: a truncated or unparseable GLB is refused by name in the pack report, never skipped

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
census_glb_rigpack({
  "target": "<directory of .glb models under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the glb-minimal directory censuses with status complete and findings kind glb_rigpack_census.

### Output and verification

Pack-level rig census over a directory of glTF 2.0 binary models: per GLB, skin count with per-skin joint counts, mesh and node counts, morph-target total, and per-animation name, channel count, and clip duration from sampler time-accessor min/max. A truncated or unparseable GLB is refused by name in the pack report, never skipped.

Verify:
- Reconcile the pack totals against the per-GLB rows, including refused rows.
- Clip durations come from sampler time-accessor min/max — cite them as accessor-derived, not as played durations.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_gltf_model`** — one model's full census (nodes, materials, per-primitive morphs). The pack-level rig summary over a directory is this tool.
- **`census_gltf_geometry`** — measured geometry of one model (bounds, manifold census). Rig facts — skins, joints, clips — are this tool.

### Failure modes

- A file target refuses target_unavailable naming that the target is not a directory — the pack census never degrades to a one-file census.
- An unparseable GLB in the pack is refused by name in the report; the pack total never silently excludes it.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_glb_rigpack 4/4 PASS: the directory rigpack census exact on the fixture (status complete, glb_rigpack_census finding), the not-a-directory refusal, and the missing/malformed legs.

---
## `census_gltf_geometry`

Geometry census of one glTF model (.gltf JSON or .glb):              decode POSITION and index accessors and measure counts,              local and world bounds, unique positions, connected              components, and the boundary/manifold/nonmanifold edge              census. Single-buffer files only; external or data-URI              buffers are refused by name

- Provider: `mesh` · class: `read` ·
  profile packs: `games` (and `full`)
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
census_gltf_geometry({
  "target": "<one .glb or .gltf model under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the glb-minimal model.glb censuses with status complete and findings kind gltf_geometry; the subject hash/size match the staged fixture exactly.

### Output and verification

Measured geometry of one glTF model: POSITION and index accessors decoded for counts, local and world bounds, unique positions, connected components, and the boundary/manifold/nonmanifold edge census. Single-buffer files only.

Verify:
- Check bounds and component counts against the accessor counts — every measure is a pure function of the decoded accessors.
- State the buffer form you censused: a GLB-carried buffer only; an external-buffer model was refused, not approximated.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_gltf_model`** — the structural census — nodes, meshes, skins, materials — with buffers NOT decoded. Measured geometry is this tool.
- **`census_blend_file`** — the Blender-backend census (objects, shape keys, actions). Native measured geometry without Blender is this tool.

### Failure modes

- External-buffer and data-URI-buffer .gltf files are refused by name — only GLB-carried (single-buffer) geometry is censused, however valid the JSON is.
- A missing target is target_unavailable; a foreign file is refused rather than measured into invented bounds.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_gltf_geometry 4/4 PASS: the GLB geometry census exact on the fixture (status complete, gltf_geometry finding, subject hash/size matched), and the missing/malformed legs.

---
## `census_vrm`

Full census of one VRM model file (0.x VRM and 1.0 VRMC_vrm extensions over glTF binary): humanoid bone mapping, blendshape / expression groups with their morph binds, spring-bone secondary motion (collider groups and joint chains), MToon / material properties, mesh / primitive / morph counts, first-person and look-at settings, and the embedded meta licence block carried verbatim with a recognised-terms classification — an unrecognised licence claim is refused, never defaulted. Structural inconsistencies are named anomalies, never silently mis-censused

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
census_vrm({
  "target": "<one .vrm / GLB model under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the glb-minimal model.glb (a plain GLB without VRM extensions) censuses with status complete and findings kind vrm_census — the honest answer for a non-VRM GLB is the census shape the probe recorded, not invented VRM facts.

### Output and verification

Full census of one VRM model (0.x VRM and 1.0 VRMC_vrm over glTF binary): humanoid bone mapping, blendshape/expression groups with morph binds, spring-bone secondary motion (collider groups, joint chains), MToon/material properties, mesh/primitive/morph counts, first-person and look-at settings, and the embedded meta licence block carried verbatim with a recognised-terms classification. Structural inconsistencies are named anomalies.

Verify:
- Quote the meta licence block verbatim with its recognised-terms classification; never paraphrase a licence claim into a different one.
- Read the anomalies list before using any mapping: an anomaly bounds the claims that depend on it.

### Near-miss neighbours — when NOT to use this tool

- **`verify_vrm_humanoid`** — verifies the humanoid mapping claims against node names, by name. The full census — expressions, springs, materials, meta — is this tool.
- **`inspect_gltf_model`** — the plain glTF census. A VRM's extension facts (humanoid, spring bone, MToon, meta) are this tool.

### Failure modes

- An unrecognised licence claim in the meta block is refused, never defaulted to a known licence — the block is carried verbatim precisely so the claim can be checked.
- Structural inconsistencies are named anomalies in the census; a model whose extensions contradict its nodes is not silently mis-censused into a clean report.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_vrm 4/4 PASS: the GLB census leg on the fixture (status complete, vrm_census finding), the honest wrong-format answer, and the missing/malformed legs.

---
## `inspect_fbx_binary`

Census one FBX binary file: header version and the node-tree name census (geometry/model/material/deformer counts). Property payloads are skipped by declared length, never interpreted

- Provider: `mesh` · class: `read` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
inspect_fbx_binary({
  "target": "<one binary .fbx file under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no FBX binary fixture exists, so the graded call handed the tool the unity-nonbundle text stand-in and it refused unsupported_target — 'target lacks the FBX binary magic (Kaydara FBX Binary)'. The node-census shape is the live schema's contract.

### Output and verification

One FBX binary file: header version and the node-tree name census (geometry/model/material/deformer counts). Property payloads are skipped by declared length, never interpreted.

Verify:
- Cite only header version and node-name counts — the census carries no property facts to quote.
- Confirm the magic refusal for foreign bytes before routing: a .fbx extension is not evidence of the binary form.

### Near-miss neighbours — when NOT to use this tool

- **`census_blend_file`** — the Blender-backend census, which also accepts .fbx — through a configured Blender, with objects/actions. The native header+node census is this tool.
- **`inspect_gltf_model`** — the glTF census. FBX binary files are this tool.

### Failure modes

- An ASCII FBX or any non-FBX bytes refuse on the binary magic — the tool never falls back to interpreting a text FBX.
- Property payloads are skipped, never interpreted: any claim about property values did not come from this census.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_fbx_binary 4/4 PASS: the contract magic refusal (unsupported_target naming the Kaydara FBX Binary magic), plus the missing-target and malformed-args legs. Contract-only coverage: no FBX binary fixture exists; only the magic-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `inspect_gltf_model`

Census one glTF model (.gltf JSON or .glb): nodes, meshes with per-primitive morph-target counts and target names, skins with joint counts, animations, materials. Buffers are not decoded

- Provider: `mesh` · class: `read` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
inspect_gltf_model({
  "target": "<one .gltf or .glb model under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the glb-minimal model.glb censuses with status complete and findings kind gltf_model.

### Output and verification

One glTF model (.gltf JSON or .glb): nodes, meshes with per-primitive morph-target counts and target names, skins with joint counts, animations, materials. Buffers are not decoded.

Verify:
- Reconcile mesh/skin/animation counts against the model's own JSON — pure functions of the document.
- For a .gltf with external buffers, the census still holds: it never needed the buffer bytes.

### Near-miss neighbours — when NOT to use this tool

- **`census_gltf_geometry`** — measured geometry — decoded accessors, bounds, edge census. The structural census is this tool.
- **`census_glb_rigpack`** — the pack-level rig summary over a directory. One model's full census is this tool.

### Failure modes

- Buffers are not decoded: geometry measures (bounds, manifold) are not in this census and must not be quoted from it.
- A missing target is target_unavailable and a foreign file is refused by name; no partial node census is fabricated for either.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_gltf_model 4/4 PASS: the GLB model census exact on the fixture (status complete, gltf_model finding), the wrong-format refusal, and the missing/malformed legs.

---
## `verify_vrm_humanoid`

Verify one VRM model's humanoid mapping claims against its own node names (VRM 0.x and VRMC_vrm 1.0): mis-mapped bones (a core bone claiming a hair or secondary node, or an eye/jaw bone claiming an unmarked node), unmapped required bones, and dangling or shared node claims are reported by name; non-standard expression presets are findings, not failures. Verify-and-report only: no rig cure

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
verify_vrm_humanoid({
  "target": "<one .vrm / GLB model under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the glb-minimal model.glb verifies with status complete and findings kind vrm_humanoid_verification — on a GLB without a humanoid mapping the honest verification is the recorded one, not a pass invented for an absent rig.

### Output and verification

Verification of one VRM model's humanoid mapping claims against its own node names (0.x and VRMC_vrm 1.0): mis-mapped bones (a core bone claiming a hair/secondary node; an eye/jaw bone claiming an unmarked node), unmapped required bones, and dangling or shared node claims — all reported by name. Non-standard expression presets are findings, not failures. Verify-and-report only: no rig cure.

Verify:
- Read every named claim class separately: mis-mapped, unmapped-required, dangling, shared — the verdict is the list, not a headline pass.
- Cross-check a disputed mapping against census_vrm's mapping rows for the same model before acting on it.

### Near-miss neighbours — when NOT to use this tool

- **`census_vrm`** — the full VRM census including the mapping as data. Verification of the mapping against node names is this tool.
- **`inspect_gltf_model`** — node names as census facts. Judging the humanoid claims made over those nodes is this tool.

### Failure modes

- The tool reports and never cures: a mis-mapped bone is a named finding, and any 'fixed' rig did not come from this call.
- Non-standard expression presets are findings, not failures — do not report them as verification failures.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). verify_vrm_humanoid 4/4 PASS: the GLB verification leg on the fixture (status complete, vrm_humanoid_verification finding), the honest wrong-format answer, and the missing/malformed legs.

## Intake addendum 2026-12-24 — VRM runtime proof (viewer oracle)

Technique adapted clean-room from pixiv/three-vrm practice (MIT; the viewer is an external oracle only — never a build dependency — and WebGPU viewer variants are out of scope: the estate render path is Vulkan/GLSL), link intake 2026-12-24. Record: hatch `~/workspace/link-intake-20261224/RECORD.md`.

A census says what a VRM claims; a runtime proof says what it does. After `census_vrm` + `verify_vrm_humanoid` pass, load the artefact in a reference VRM viewer (three-vrm-class, external oracle only — never a build dependency) and record, in the run record: (1) load with zero errors; (2) facing normalisation applied for 0.x exports before any measurement; (3) scripted expression sweep — blink, each viseme, each preset — with the geometry delta measured per expression (a morph that moves <1 px at proof framing is a named defect, per the Prima Fac_Mth_ finding, not a pass); (4) spring-bone displacement measured in pixels under a standard sway, per chain; (5) one VRMA/humanoid clip retargeted and played, joints checked against the humanoid map. Skeleton-merge / draw-call optimisations in the viewer are viewer-local and never feed back into the artefact.

## Guardrails

- Preconditions: the model target is the glTF, GLB, VRM, or FBX binary the task names, inspected as data — nothing in this family renders or converts the model.
- Forbidden: reporting a VRM humanoid mapping as verified that verify_vrm_humanoid did not pass; presenting a geometry census number the measurement did not produce (manifold and geometry readings quote the tool, never an impression); censusing a rigpack at a directory other than the one named.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the mesh readings — the GLB rigpack census, the measured glTF geometry census, the glTF model census, the VRM census, humanoid verification, and the native FBX binary census.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: geometry and rig counts reconcile against the model's own structures as the tools measure them; a humanoid verdict carries the verifier's result verbatim.
- Failure output: the tool's refusal verbatim, naming the target it failed on
