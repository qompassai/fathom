---
name: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-rpgmaker
description: >-
  Extract RPG Maker material with fathom's RPG Maker family: the RGSS archive
  census and extraction (RGSSAD v1/v3), MV/MZ encrypted audio and image
  decryption with per-file verification, the SRD compressed-data restoration
  to plain JSON, and the event-command parse into torogao-scene/1 event
  graphs. Covers 6 fathom tools, each with a full section (call shape, worked
  example, verification, near-miss neighbours, failure modes). Use when an
  RGSS archive must be censused or extracted, an MV/MZ title's encrypted audio
  or images decrypted, a compressed-only MV/MZ database restored to plain
  JSON, or MV/MZ event programs parsed into scene-spec event graphs. Trigger
  keywords: extract_rgss_archive, inspect_rgss_archive,
  extract_rpgmaker_mv_audio, extract_rpgmaker_mv_data,
  extract_rpgmaker_mv_event_graphs, extract_rpgmaker_mv_images, RGSSAD,
  rpgmvo, rpgmvp, SRD Data Compressor, event graphs, torogao-scene.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - extract_rgss_archive
    - extract_rpgmaker_mv_audio
    - extract_rpgmaker_mv_data
    - extract_rpgmaker_mv_event_graphs
    - extract_rpgmaker_mv_images
    - inspect_rgss_archive
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom RPG Maker extraction — RGSS archives and MV/MZ encrypted assets, data, and event graphs

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two eras, one discipline. The RGSS side (XP/VX/VX Ace) is archive work: census first, extract second, reconcile the two. The MV/MZ side is decryption and restoration work: the holding's own System.json key decrypts its audio and images (the key is never recorded, and every decrypted payload is verified — container magic for audio, PNG signature + IHDR for images — before it is written; failures are recorded, never written), the compressed-data verb restores the plain data/*.json tree the rest of the fleet reads, and the event-graph verb types the command programs while preserving plugin/script commands verbatim as the explicitly unmapped classes. Two of these tools (RGSS extraction/census, MV data) are contract-only in the suite — no RGSSAD or data/compressed fixture exists — and their sections claim only the probed signature/directory refusals.

## The workflow — how the family composes

1. **RGSS: census before extraction — `inspect_rgss_archive`** first: entry names, sizes, and SHA-256 of every entry's decrypted payload. Then **`extract_rgss_archive`** into the output directory (entry paths confined to it), and reconcile the extraction manifest against the census. A target without the RGSSAD signature is refused by both verbs — that refusal is the contract on non-RGSS input.
2. **Restore data before reading it — `extract_rpgmaker_mv_data`** when the title ships compressed-only (data/compressed/*.json, LZ-string base64): payloads that decompress and parse land as plain JSON; payloads that do not are recorded, never written. Every later MV/MZ verb (event graphs here; dialogue and story graph in the dialogue skill) reads the plain tree this step restores.
3. **Decrypt assets — `extract_rpgmaker_mv_audio` and `extract_rpgmaker_mv_images`** over the game tree: the System.json key is used in memory and never recorded; each manifest row verifies the decrypted payload (container magic / PNG signature + IHDR) and only verified payloads are written.
4. **Parse programs — `extract_rpgmaker_mv_event_graphs`** over the plain data/*.json: typed nodes for the mapped command classes, plugin (356/357) and script (355/655) commands preserved verbatim as unmapped, every node carrying its source commands so flattening reproduces the original lists; read mapped_percent as the parse's honesty figure.

Discipline: all extraction verbs here are Observe-class (default-deny until allowlist-named); inspect_rgss_archive is the family's one read-class verb. A manifest that lists only successes is a failed leg — recorded-never-written is a first-class outcome in every verb.

## `extract_rgss_archive`

Extract the decrypted entries of an RPG Maker RGSS archive (RGSSAD version 1 and version 3) into an output directory under a target root, with a manifest; entry paths are confined to the output directory

- Provider: `rpgmaker` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_rgss_archive({
  "target": "<an RGSSAD archive (v1 or v3) under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (contract eval extract_rgss_archive__contract-primary): {"target": "@ref:unity-nonbundle/notabundle.bin", "output_dir": "@work:out"} — a non-RGSSAD file, because no RGSSAD fixture exists; the graded behaviour is the signature refusal below.

### Output and verification

The decrypted entries of an RGSS archive (RGSSAD version 1 and version 3) written into the output directory, with a manifest; entry paths are confined to the output directory. Observe-class: default-deny until allowlist-named.

Verify:
- Reconcile the manifest against inspect_rgss_archive's census of the same archive (names, sizes, decrypted-payload SHA-256s) — extraction that disagrees with the census is a finding, not a result.
- Every landed path must sit inside the output directory; confinement is part of the contract.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_rgss_archive (this skill)`** — the read-only census of the same archive (names, sizes, decrypted SHA-256) — inspect BEFORE extracting, and verify against it after.
- **`extract_rar_archive / extract_zip_archive (archives skill / extraction family)`** — RAR and ZIP containers. An RGSSAD archive is neither, whatever its extension.
- **`extract_rpgmaker_mv_data (this skill)`** — the MV/MZ compressed-JSON data verb. RGSS (XP/VX/VX Ace era) archives are this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no RGSSAD fixture exists; the probed behaviour on a foreign file is an unsupported_target refusal — "target lacks the RGSSAD signature". No entries are fabricated for an archive that is not there.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_rgss_archive 4/4 PASS: CONTRACT-ONLY coverage — no archive was extracted: the graded contract is the probed unsupported_target RGSSAD-signature refusal, plus the missing-target, wrong-format, and malformed-args refusals. The v1/v3 extraction happy path is unproven by this suite.

---
## `extract_rpgmaker_mv_audio`

Decrypt and extract a RPG Maker MV/MZ game's encrypted audio (.rpgmvo/.rpgmvm) from its www tree into an output directory under a target root, using the encryptionKey in data/System.json (the key itself is never recorded), with a manifest whose rows verify the decrypted container magic

- Provider: `rpgmaker` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_rpgmaker_mv_audio({
  "target": "<an MV/MZ game tree (www layout) under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (extract_rpgmaker_mv_audio__mv-tree): {"target": "@ref:rpgmaker-mv", "output_dir": "@work:out"}. On the fixture: status partial, findings rpgmaker_mv_audio_extract + entries, coverage examined 1 / total 1, entries 1, bytes_written 53, key_source system_json, has_encrypted_audio true.

### Output and verification

The game's encrypted audio (.rpgmvo/.rpgmvm) decrypted to plain files in the output directory, using the encryptionKey in data/System.json — the key itself is never recorded. The manifest's rows verify each decrypted file's container magic. Observe-class: default-deny until allowlist-named.

Verify:
- Read the manifest rows: each entry's decrypted container magic was verified — an entry without that verification is not extracted, it is recorded.
- key_source must read system_json and the key value must appear nowhere in the output or report.
- Status partial with full per-entry accounting is a real result; quote the entries finding, not just the headline.

### Near-miss neighbours — when NOT to use this tool

- **`transcode_mv_audio (sibling conversion skill)`** — re-encrypts transcoded audio to .rpgmvm for the Android build. Plain decrypted audio for study is this tool.
- **`extract_rpgmaker_mv_images (this skill)`** — the same decryption discipline for .rpgmvp images. Audio files are this tool.
- **`census_audio_tree (games audio skill)`** — header census of audio once it is plain. It decrypts nothing.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_rpgmaker_mv_audio 4/4 PASS: the MV-tree audio extraction on the rpgmaker-mv fixture (1 entry, 53 bytes written, key_source system_json, container magic verified per manifest row), plus the missing-target, wrong-format, and malformed-args refusals.

---
## `extract_rpgmaker_mv_data`

Decompress and extract a RPG Maker MV/MZ game's SRD Data Compressor database (data/compressed/*.json, each stored as LZ-string base64) into an output directory under a target root as plain JSON, with a manifest; payloads that do not decompress or do not parse as JSON are recorded, never written. Restores the plain data tree the other MV/MZ lanes locate (data/System.json and the map/database files) for titles that ship compressed-only

- Provider: `rpgmaker` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_rpgmaker_mv_data({
  "target": "<an MV/MZ game tree carrying data/compressed/ under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (contract eval extract_rpgmaker_mv_data__contract-primary): {"target": "@ref:unity-nonbundle/notabundle.bin", "output_dir": "@work:out"}. The MV fixture carries no data/compressed directory, so the graded behaviour is the refusal below naming the missing directory.

### Output and verification

A compressed-only MV/MZ database restored as plain JSON: each data/compressed/*.json (stored as LZ-string base64) decompressed into the output directory as plain JSON, with a manifest. Payloads that do not decompress or do not parse as JSON are recorded, never written. This restores the plain data tree (data/System.json, map/database files) the other MV/MZ lanes locate. Observe-class: default-deny until allowlist-named.

Verify:
- Run this BEFORE the dialogue / event-graph / story-graph verbs on a compressed-only title — they read the plain data/*.json tree this tool restores.
- A recorded-but-unwritten payload is a disposition, not a gap to fill by hand: quote the manifest's reason.

### Near-miss neighbours — when NOT to use this tool

- **`extract_rpgmaker_mv_event_graphs (this skill)`** — parses the PLAIN data/*.json into event graphs. It does not decompress the SRD compressed layout.
- **`extract_rpgmaker_dialogue (dialogue skill)`** — reads plain data/*.json for Show Text / choice commands. Compressed-only data routes here first.
- **`extract_rgss_archive (this skill)`** — RGSS-era archives. The MV/MZ compressed database is this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: the probed behaviour is an unsupported_target refusal — "no data/compressed directory under the target or its www directory". A plain (uncompressed) MV tree is not this tool's input and is not an error to work around.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_rpgmaker_mv_data 4/4 PASS: CONTRACT-ONLY coverage — no database was decompressed: the graded contract is the probed unsupported_target refusal naming the missing data/compressed directory, plus the missing-target, wrong-format, and malformed-args refusals. The decompress-to-plain-JSON happy path is unproven by this suite.

---
## `extract_rpgmaker_mv_event_graphs`

Parse RPG Maker MV/MZ event commands (data/*.json: map event pages, CommonEvents, Troops) into estate scene-spec-shaped event graphs (torogao-scene/1 envelope) with a switch/variable state schema: dialogue, choices, conditionals, loops, movement routes, battle and shop processing are typed nodes; plugin commands (356/357) and script commands (355/655) are preserved verbatim as the explicitly unmapped classes, and every node carries its source commands so flattening reproduces the original lists

- Provider: `rpgmaker` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_rpgmaker_mv_event_graphs({
  "target": "<an MV/MZ game tree with plain data/*.json under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (extract_rpgmaker_mv_event_graphs__mv-tree): {"target": "@ref:rpgmaker-mv", "output_dir": "@work:out"}. On the fixture: status partial, finding kind maker_event_graphs, commands 4, graphs 1, mapped_percent 100.0, title 'Fixture Quest'.

### Output and verification

Event graphs in the estate scene-spec shape (torogao-scene/1 envelope) parsed from data/*.json — map event pages, CommonEvents, Troops — with a switch/variable state schema: dialogue, choices, conditionals, loops, movement routes, battle and shop processing are typed nodes; plugin commands (356/357) and script commands (355/655) are preserved verbatim as the explicitly unmapped classes; every node carries its source commands so flattening reproduces the original lists. Observe-class: default-deny until allowlist-named.

Verify:
- Check mapped_percent and the unmapped classes: plugin/script commands preserved verbatim are accounted content, not missing content — but they are NOT typed behaviour.
- Round-trip discipline: flattening a graph must reproduce the original command lists; a graph that cannot flatten back is not a faithful parse.

### Near-miss neighbours — when NOT to use this tool

- **`reconstruct_rpgmaker_story_graph (dialogue skill)`** — the cross-map story graph (transfer / call / branch edges) over the same data. Per-event command graphs are this tool; story structure is that one.
- **`extract_rpgmaker_dialogue (dialogue skill)`** — the dialogue.jsonl text dump (Show Text + choices only). Full typed event programs are this tool.
- **`extract_rpgmaker_mv_data (this skill)`** — restores compressed-only data to plain JSON first. Event graphs read the plain tree.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_rpgmaker_mv_event_graphs 4/4 PASS: the MV-tree event-graph parse on the rpgmaker-mv fixture (1 graph, 4 commands, mapped_percent 100.0, torogao-scene/1 shape), plus the missing-target, wrong-format, and malformed-args refusals.

---
## `extract_rpgmaker_mv_images`

Decrypt and extract a RPG Maker MV/MZ game's encrypted images (.rpgmvp) from its game tree into an output directory under a target root, using the encryptionKey in data/System.json (the key itself is never recorded), with a manifest whose rows verify the decrypted PNG signature and IHDR; payloads that fail verification are recorded, never written

- Provider: `rpgmaker` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_rpgmaker_mv_images({
  "target": "<an MV/MZ game tree under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (extract_rpgmaker_mv_images__mv-tree): {"target": "@ref:rpgmaker-mv", "output_dir": "@work:out"}. On the fixture: status partial, findings rpgmaker_mv_image_extract + entries, coverage examined 1 / total 1, entries 1, bytes_written 67, key_source system_json, has_encrypted_images true.

### Output and verification

The game's encrypted images (.rpgmvp) decrypted to plain PNGs in the output directory, using the encryptionKey in data/System.json — the key itself is never recorded. The manifest's rows verify each decrypted payload's PNG signature and IHDR; payloads that fail verification are recorded, never written. Observe-class: default-deny until allowlist-named.

Verify:
- Read the manifest rows: signature + IHDR verification per entry is the extraction claim; a failed payload is a recorded disposition, never a written file.
- The encryption key must appear nowhere in the manifest or report — key_source system_json is the only key fact recorded.

### Near-miss neighbours — when NOT to use this tool

- **`extract_rpgmaker_mv_audio (this skill)`** — the same discipline for encrypted audio. Images are this tool.
- **`decode_unity_textures (games extraction skill)`** — Unity Texture2D decode. MV/MZ .rpgmvp decryption is this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_rpgmaker_mv_images 4/4 PASS: the MV-tree image extraction on the rpgmaker-mv fixture (1 entry, 67 bytes written, key_source system_json, PNG signature/IHDR verified per manifest row, failed payloads recorded never written), plus the missing-target, wrong-format, and malformed-args refusals.

---
## `inspect_rgss_archive`

RPG Maker RGSS archive census (RGSSAD version 1 and version 3): entry names, sizes, and SHA-256 of every entry's decrypted payload

- Provider: `rpgmaker` · class: `read` ·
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
inspect_rgss_archive({
  "target": "<an RGSSAD archive (v1 or v3) under a target root>"
})
```

Suite call args (contract eval inspect_rgss_archive__contract-primary): {"target": "@ref:unity-nonbundle/notabundle.bin"} — a non-RGSSAD file, because no RGSSAD fixture exists; the graded behaviour is the signature refusal below.

### Output and verification

The RGSS archive census: entry names, sizes, and the SHA-256 of every entry's decrypted payload (RGSSAD version 1 and version 3). Read-class; nothing is written or extracted.

Verify:
- Run this BEFORE extract_rgss_archive and reconcile the extraction manifest against these names/sizes/hashes afterwards.
- The hashes are of DECRYPTED payloads — compare like with like when checking landed files.

### Near-miss neighbours — when NOT to use this tool

- **`extract_rgss_archive (this skill)`** — writes the entries this census lists. Census first, extract second.
- **`inspect_archive_container (archives skill)`** — the signature-routed ZIP/RAR census. RGSSAD is not routed there; it has its own census here.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no RGSSAD fixture exists; the probed behaviour on a foreign file is an unsupported_target refusal — "target lacks the RGSSAD signature". No entry list is fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_rgss_archive 4/4 PASS: CONTRACT-ONLY coverage — no archive was censused: the graded contract is the probed unsupported_target RGSSAD-signature refusal, plus the missing-target, wrong-format, and malformed-args refusals. The v1/v3 entry census is unproven by this suite.

## Guardrails

- Preconditions: the holding is in hand in the era's form (RGSSAD archive for XP/VX/VX Ace; the MV/MZ game tree with its System.json for the encrypted-assets verbs), and inspect_rgss_archive has censused an RGSS target before extract_rgss_archive runs on it.
- Forbidden: recording the System.json decryption key — it is used in memory and never recorded; writing a decrypted payload that failed its verification (container magic for audio, PNG signature + IHDR for images — failures are recorded, never written); writing an MV data payload that did not decompress and parse (recorded, never written); mapping plugin (356/357) or script (355/655) commands into typed classes — they are preserved verbatim as the explicitly unmapped classes.
- Stop conditions: a target without the RGSSAD signature is refused by both RGSS verbs — that refusal is the contract on non-RGSS input; or an extraction manifest does not reconcile against the census — stop and name the unreconciled entries.
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the RGSS extraction (decrypted entries confined to the output directory) with its manifest reconciled against the census; the restored plain data/*.json tree; the decrypted MV/MZ audio and image trees with per-row verification; and the event-graph documents (typed nodes, unmapped classes verbatim, mapped_percent as the parse's honesty figure).
- Homes: the output directory under a configured target root named by the call; the original holding is never written.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: every decrypted payload verifies before it is written (container magic / PNG signature + IHDR); extraction reconciles entry-for-entry against the inspect_rgss_archive census (names, sizes, SHA-256).
- Failure output: the tool's refusal verbatim, naming the target it failed on
