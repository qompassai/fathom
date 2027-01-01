---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects
description: >-
  Census project-shaped artefacts with fathom: one mesh file through the configured Blender backend, a Pixel Game Maker MV project document, a Python application tree, a Tauri v2 ELF's embedded assets, and a single Python artifact (.pyc or PyInstaller archive) in depth. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_blend_file`, `census_pgmmv_project`, `census_python_app`, `census_tauri_assets`, `inspect_python_artifact`. Use when a mesh file must be censused through Blender, a PGMMV project document inventoried, a Python app tree censused, a Tauri binary's embedded assets manifested, or one .pyc / PyInstaller archive read in depth. Trigger keywords: census_blend_file, census_pgmmv_project, census_python_app, census_tauri_assets, inspect_python_artifact, Blender census, Pixel Game Maker MV, AGTK, PGMMV enc, Weakfish, Twofish key derivation, pyc, PyInstaller, Tauri assets.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_blend_file
    - census_pgmmv_project
    - census_python_app
    - census_tauri_assets
    - inspect_python_artifact
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom projects — Blender mesh census, PGMMV, Python apps, Tauri assets, Python artefacts

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Five censuses of things that are projects or their build artefacts, each with a named environmental or scope boundary the record must carry: census_blend_file depends on an operator-configured Blender backend (unconfigured → configuration_invalid, an environment fact, not a file verdict) and is execute-class; census_tauri_assets and inspect_python_artifact are contract-proven only — no ELF fixture exists for the first, and the second's bounded marshal reader is narrower than current CPython, so its refusals are reader-scope findings, not corrupt-file verdicts. census_pgmmv_project and census_python_app carry positive run proof on their fixtures.

## The workflow — how the family composes

1. **`census_blend_file`** for one mesh file (.blend/.fbx/.gltf/.glb/.obj) through the Blender backend: check the backend state first — a configuration_invalid refusal means the environment is unconfigured, and the record says so. Blender runs headless, factory startup, script execution DISABLED; that disable is part of the contract, never a setting to relax for a stubborn file. Optional export_gltf writes a GLB for re-census by `inspect_gltf_model` (meshes family). Execute-class: allow_tools naming required.
2. **`census_pgmmv_project`** for one AGTK data/project.json: folder-expanded leaf counts, vocabularies, plugin files, player object id. A document missing an identity list refuses by name — no partial census from the surviving lists.
3. **Python, two grains**: `census_python_app` for the tree (.pyc inventory by header magic, sources, module graph, entry points, route literals) — for a Python app WITH a built JS frontend, the core census skill's `census_combined_app` owns the combined question; `inspect_python_artifact` for ONE .pyc (code-object tree) or PyInstaller archive (CArchive TOC + PYZ census), carrying the reader-scope caveat: an unsupported marshal type byte is a refusal about the reader, not the file.
4. **`census_tauri_assets`** for one Tauri v2 ELF: asset manifest from the .data.rel.ro table (paths, stored/decoded sizes, SHA-256 of decoded bytes) — census only, nothing extracted; non-ELF or table-less binaries refuse by name.

## `census_blend_file`

Census one mesh file (.blend/.fbx/.gltf/.glb/.obj) through the operator-configured Blender backend, run headless with factory startup and automatic script execution disabled: objects with parents, mesh vertex/polygon counts and shape keys, armature bones, actions. Optional export_gltf writes a GLB into output_dir for re-census by inspect_gltf_model

- Provider: `blender` · class: `execute` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `export_gltf` | boolean | no | — |
| `output_dir` | string | no | Output directory under a configured target root (required when export_gltf is set) |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_blend_file({
  "target": "<one .blend/.fbx/.gltf/.glb/.obj file under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): ENVIRONMENT-BOUND — the Blender backend (providers.blender.program) is not configured in the eval sandbox, so even the supported gltf-minimal model.gltf target refused configuration_invalid. Execute-class: allow_tools naming is required on a configured host.

### Output and verification

One mesh file (.blend/.fbx/.gltf/.glb/.obj) through the operator-configured Blender backend, headless with factory startup and automatic script execution disabled: objects with parents, mesh vertex/polygon counts and shape keys, armature bones, actions. Optional export_gltf writes a GLB into output_dir for re-census by inspect_gltf_model.

Verify:
- State the backend state with any result or refusal: configured-and-ran, or configuration_invalid — the two are different records.
- If export_gltf ran, re-census the GLB with inspect_gltf_model and reconcile object counts before citing them.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_gltf_model`** — the native glTF census — no Blender, no backend to configure. The Blender-mediated census (shape keys, actions, .blend/.obj) is this tool.
- **`inspect_fbx_binary`** — the native FBX header/node census. A full FBX scene census goes through this tool's Blender backend.

### Failure modes

- An unconfigured backend refuses configuration_invalid — that is an environment fact, not a verdict on the file; do not report the mesh as unreadable.
- An unsupported extension refuses unsupported_target naming the supported set (blend/fbx/glb/gltf/obj); Blender script execution stays disabled — a .blend needing its scripts run is out of contract.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_blend_file 4/4 PASS: the environment-bound contract refusal (configuration_invalid naming the unconfigured Blender backend), the unsupported-extension refusal, and the missing/malformed legs. Contract-only coverage: the Blender backend is not configured in the eval sandbox; only the configuration_invalid refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `census_pgmmv_project`

Census one Pixel Game Maker MV (AGTK) project document (data/project.json): folder-expanded leaf counts for scenes, objects, animations and texts, placed scene parts, action and link totals, the command vocabulary and link-condition vocabulary with counts, registered plugin files, and the player object id. Fail-closed: a non-JSON payload or a document missing an identity list (sceneList / objectList / animationList) is refused by name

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
census_pgmmv_project({
  "target": "<Pixel Game Maker MV data/project.json under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the pgmmv-project project.json censuses with status complete and findings kind pgmmv_project.

### Output and verification

One Pixel Game Maker MV (AGTK) project document: folder-expanded leaf counts for scenes, objects, animations and texts, placed scene parts, action and link totals, the command vocabulary and link-condition vocabulary with counts, registered plugin files, and the player object id.

Verify:
- Reconcile leaf counts as folder-expanded counts, not top-level list lengths — the two differ by design.
- Read the command/link-condition vocabularies as the project's used vocabulary, not the engine's full vocabulary.

### Near-miss neighbours — when NOT to use this tool

- **`census_game_tree (games census skill)`** — fingerprints a whole title tree's engine. One PGMMV project document's internal census is this tool.
- **`census_html5_shell`** — RPG Maker / web payload families. Pixel Game Maker MV is a different engine; its project.json is this tool.

### Failure modes

- A non-JSON payload, or a document missing an identity list (sceneList / objectList / animationList), is refused by name — no partial project census is assembled from the lists that do exist.
- A missing target is target_unavailable and empty args invalid_request; folder counts are never estimated from file sizes.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_pgmmv_project 4/4 PASS: the project census exact on the fixture (status complete, pgmmv_project finding), the wrong-format refusal, and the missing/malformed legs.

### PGMMV `enc` static key derivation — the method of record

A PGMMV title whose resource files are `enc`-framed is not key-blocked: the key is derivable statically from the title's own files, in one pass. (Folded 2026-12-20; source: `originals-cleanroom-programme-20261204/STATIC-KEY-DERIVATION-20261205.md`, confirmed by the correction at `re-completeness-audit-20261207/AUDIT.md` §1b. This section carries the *method*; whether it becomes a permanent fathom rung is a separate decision — register G-30 — and nothing here claims a rung exists.)

**Recognise the layer.** Each protected file opens with bytes 0–2 `"enc"` and byte 3 = the final-block padding count; `(size − 4)` is divisible by 16 for every file, and plaintext length = `size − 4 − byte3`. In Boragon Doll even the plaintext framing sits inside the transform; in Agnietta the framing (26 JS plugins, SpiderMonkey XDR magic visible at offset 4) sits outside it. Either way the derivation below is the same.

**Derive the operative key — the `info.json` key is wrapped, never use it raw.**

1. Take the `key` field of `Resources/data/info.json` (base64; 16 bytes decoded on Agnietta, 32 on Boragon Doll) — cited as a locator only. In raw form it opens nothing: the earlier lanes tried exactly that, with AES-128/192/256 in ECB/CBC/CTR/CFB/OFB, EVP derivations, RC4 and XXTEA, and missed every time. They never tried the wrap, and never tried Twofish.
2. Base64-decode the field, then CBC-decrypt under **"Weakfish"** (a fixed keyless rotate permutation) with the fixed IV `A047E93D230A4C62A744B1A4EE857FBA`. The result is the key string, NUL-padded.
3. The operative key is the unwrapped string **with padding stripped** — padded forms fail (verified by a failed first attempt with library defaults, recorded as a FAIL before the cure).

**Decrypt the resources.** Unwrapped key ≤ 8 bytes → Weakfish CBC decryption. Longer → Twofish-CBC, with a subkey made by XOR-ing the plaintext length (little-endian) into the key's first bytes (0x00→0x01 after XOR).

**Positive control — a derivation ships its decryption-parse control, or it is a FAIL.** A decryption that parses is the control; garbage output is reported as a failure, not argued around.

- **Agnietta (EB-3): KEY DERIVED → EXTRACTED.** Operative key 8 bytes (sha256 `b72f2207…`; material seat-held in the title's `derived-key-20261205.txt`). Control: all 26 plugins decrypt to complete readable JavaScript source. Full extraction **2,025/2,025** enc files (26 plugins + 1,999 PNGs), 0 failures, **twin-run byte-identical** (manifest sha256 `818292fc…`).
- **Boragon Doll (EB-4): KEY DERIVED → EXTRACTED.** Operative key 17 bytes (sha256 `33a4802b…`; material seat-held likewise). Control: `project.json` decrypts to JSON that parses in full (12,608,469 B). Full extraction **487/487** enc files, 0 failures, 340/340 PNG + 181/181 OGG + 2/2 GIF magic-valid, **twin-run byte-identical** (manifest sha256 `e74f0182…`).

Key material itself is never written into a skill or record — hashes above are verification anchors; the operative keys live in the titles' seat-held derivation files. A hypothetical future PGMMV build shipping no `info.json` key is not covered by this method and is named as such when met, not forced through it.

---
## `census_python_app`

Python application tree census: every .pyc inventoried with its              interpreter version identified from the header magic, .py sources with              their imports and the in-tree module graph, distribution metadata and              entry points, and web-framework route literals

- Provider: `python` · class: `read` ·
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
census_python_app({
  "target": "<Python application tree under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the combined-app-python-only fixture censuses with status complete, findings kind python_app_census, coverage examined 1 / exhaustive true / total 1.

### Output and verification

Python application tree census: every .pyc inventoried with its interpreter version identified from the header magic, .py sources with imports and the in-tree module graph, distribution metadata and entry points, and web-framework route literals.

Verify:
- Reconcile the module graph against the tree's .py files — every in-tree import edge should land on an inventoried module or be named external.
- Cite .pyc versions from the magic table the census used, per file, not as one tree-wide version.

### Near-miss neighbours — when NOT to use this tool

- **`census_combined_app (core census skill)`** — a Python app WITH a built JS frontend, censused as one app with its seam. A Python-only tree is this tool.
- **`inspect_python_artifact`** — one .pyc or PyInstaller archive in depth (code-object tree, CArchive TOC). The whole-tree census is this tool.

### Failure modes

- A .pyc's interpreter version comes from its header magic — an unrecognised magic is reported as such, never mapped to the nearest known version.
- A missing target is target_unavailable; a foreign file yields the honest answer, not an invented module graph.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_python_app 4/4 PASS: the app census exact on the fixture (status complete, exhaustive coverage), the honest wrong-format answer, and the missing/malformed legs.

---
## `census_tauri_assets`

Embedded-asset census of one Tauri v2 ELF binary: walk the .data.rel.ro asset table, resolve key/value pointers through R_X86_64_RELATIVE relocations, brotli-decode each value in memory, and report the asset manifest (paths, stored/decoded sizes, SHA-256 of decoded bytes). Census only; nothing is extracted to disk. Non-ELF targets and binaries without a Tauri asset table are refused by name

- Provider: `game` · class: `read` ·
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
census_tauri_assets({
  "target": "<one Tauri v2 ELF binary under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no ELF fixture exists, so the graded leg is the wrong-format contract — handed the unity-nonbundle text stand-in the tool refused artifact_integrity_mismatch, 'not an ELF binary'. It carries 3 suite evals, not 4 (no separate positive fixture leg).

### Output and verification

Embedded-asset census of one Tauri v2 ELF binary: the .data.rel.ro asset table walked, key/value pointers resolved through R_X86_64_RELATIVE relocations, each value brotli-decoded in memory, and the asset manifest reported (paths, stored/decoded sizes, SHA-256 of decoded bytes). Census only; nothing is extracted to disk.

Verify:
- Reconcile manifest sizes: decoded size and SHA-256 are over the brotli-decoded bytes, stored size over the table entry — do not mix the two.
- State the census-only boundary in the record: paths and hashes, no extracted files.

### Near-miss neighbours — when NOT to use this tool

- **`census_web_tree`** — censuses a web tree on disk. A Tauri app's assets embedded inside its ELF binary are this tool.
- **`inspect_artifact`** — generic file identity/classification. The Tauri asset-table walk is this tool.

### Failure modes

- A non-ELF target, or an ELF without a Tauri asset table, is refused by name — no asset manifest is assembled from unrelated sections.
- Nothing is extracted: decoded bytes exist in memory for hashing only, so any file on disk claiming to be this census's output is not.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_tauri_assets 3/3 PASS: the not-an-ELF contract refusal (artifact_integrity_mismatch), plus the missing-target and malformed-args legs — 3/3. Contract-only coverage: no Tauri ELF fixture exists; only the not-an-ELF refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `inspect_python_artifact`

Python artifact census: a .pyc (PEP 552 header facts and the code-object tree — functions, classes, lambdas, names, string constants — read with a bounded marshal reader) or a PyInstaller archive (CArchive TOC with stored-byte SHA-256 per entry and the nested PYZ module census); bytecode instructions are not decoded

- Provider: `python` · class: `read` ·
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
inspect_python_artifact({
  "target": "<one .pyc file or PyInstaller archive under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): READER-SCOPE — the bounded marshal reader is narrower than current CPython (a PEP 552 hash-based .pyc is refused on an unknown marshal type byte) and no PyInstaller CArchive fixture exists; the graded leg handed the tool the unity-nonbundle stand-in and graded the not-a-pyc/PyInstaller refusal.

### Output and verification

Python artifact census: a .pyc (PEP 552 header facts and the code-object tree — functions, classes, lambdas, names, string constants — via a bounded marshal reader) or a PyInstaller archive (CArchive TOC with stored-byte SHA-256 per entry and the nested PYZ module census). Bytecode instructions are not decoded.

Verify:
- Distinguish the refusal classes in the record: not-a-pyc/PyInstaller vs unsupported-marshal-type — they route differently.
- For a PyInstaller archive, reconcile the PYZ module census against the CArchive TOC entries.

### Near-miss neighbours — when NOT to use this tool

- **`census_python_app`** — the whole-tree census (.pyc inventory by magic, sources, module graph). One artifact's code-object tree or archive TOC is this tool.
- **`inspect_artifact`** — generic identity. Python-specific structure is this tool.

### Failure modes

- A .pyc using a marshal type byte outside the reader's subset is refused by name — a reader-scope refusal, not a corrupt-file verdict; do not report the artifact as invalid Python.
- Bytecode is never decoded: instruction-level claims about a code object did not come from this census.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_python_artifact 4/4 PASS: the contract refusal on the stand-in target, the .pyc reader-scope refusal class, and the missing/malformed legs. Contract-only coverage: the marshal reader's support is narrower than current CPython and no PyInstaller fixture exists; only the refusal contracts were graded — this proof claims the graded refusal/availability contract only, not a positive run.

## Guardrails

- Preconditions: the project artefact (blend file, PGMMV project, Python app, Tauri asset tree, Python artefact) is in hand and routes to its matching census tool.
- Forbidden: executing the censused project's code (census is static); claiming a census for an artefact class no tool in this family reads.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the project census for the artefact's class (mesh census, project census, app census, asset inventory, artefact inspection).
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: census counts are deterministic over the same artefact and re-runnable.
- Failure output: the tool's refusal verbatim, naming the target it failed on
