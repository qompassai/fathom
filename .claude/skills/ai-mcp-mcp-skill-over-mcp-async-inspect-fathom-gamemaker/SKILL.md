---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-gamemaker
description: >-
  Work GameMaker data.win files with fathom: the FORM chunk census (GEN8, STRG, chunk counts) and extraction of the AUDO chunk's embedded audio under a declared-size/span check, with a manifest. Covers 2 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `inspect_gamemaker_datawin`, `extract_gamemaker_audio`. Use when a GameMaker data.win must be censused (chunks, GEN8 names, STRG table, counts) or its embedded AUDO audio extracted with a manifest. Trigger keywords: inspect_gamemaker_datawin, extract_gamemaker_audio, GameMaker, data.win, FORM chunk, AUDO, GEN8, STRG.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - inspect_gamemaker_datawin
    - extract_gamemaker_audio
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom GameMaker — data.win census and AUDO extraction

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two tools, one container: inspect_gamemaker_datawin censuses the FORM chunk table (walked exactly to the FORM end), and extract_gamemaker_audio writes the AUDO chunk's entries out — each only when its declared size equals its offset-table span. Both are contract-proven only: no data.win fixture exists in the suite tree, and each tool's graded leg is the FORM-magic refusal on a foreign target, stated plainly in the Proof sections. The census/extraction split is the family's routing: counts and names first, files when they are the deliverable.

## The workflow — how the family composes

1. **`inspect_gamemaker_datawin` first**: the FORM chunk table walked exactly to the FORM end (a walk that does not tile is a failed census, not a partial one), GEN8 display/file names, the STRG string table, entry counts for the standard chunks. These counts are the expectation the extraction manifest is checked against.
2. **`extract_gamemaker_audio`** when the audio files are the deliverable: each AUDO entry ([u32 size][audio bytes]) is written to the output directory ONLY when its declared size equals its offset-table span; a size disagreement refuses that entry — never a truncation to fit. Read the manifest per entry.
3. **Both tools refuse non-FORM targets whole-call** on the FORM magic, writing nothing: a data.win extension is not evidence of the container.

Cross-reference: a whole title tree's fingerprint is `census_game_tree` (games census skill); FSB5/FMOD audio is the game audio family — GameMaker AUDO entries are neither.

## `inspect_gamemaker_datawin`

Census one GameMaker data.win: the FORM chunk table (walked exactly to the FORM end), GEN8 display/file names, the STRG string table, and entry counts for the standard count + offset-table chunks

- Provider: `gamemaker` · class: `read` ·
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
inspect_gamemaker_datawin({
  "target": "<one GameMaker data.win file under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no GameMaker data.win (FORM) fixture exists; the graded call handed the tool the unity-nonbundle stand-in and it refused unsupported_target — 'target lacks the GameMaker FORM magic'.

### Output and verification

One GameMaker data.win: the FORM chunk table (walked exactly to the FORM end), GEN8 display/file names, the STRG string table, and entry counts for the standard count + offset-table chunks.

Verify:
- Reconcile chunk counts against the FORM table — every standard chunk is counted or its absence is the fact.
- Read GEN8 names as the file's own display/file names, not as filesystem paths.

### Near-miss neighbours — when NOT to use this tool

- **`extract_gamemaker_audio`** — extracts the AUDO chunk's audio from the same file, with a manifest. The chunk census is this tool and writes nothing.
- **`census_game_tree (games census skill)`** — fingerprints the whole title tree. One data.win's internal chunk census is this tool.

### Failure modes

- A chunk walk that does not end exactly at the FORM end is a failed census, not a partial one assembled from the chunks seen.
- A non-FORM target refuses on the magic; a data.win extension is not evidence of the FORM container.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). inspect_gamemaker_datawin 4/4 PASS: the contract FORM-magic refusal (unsupported_target), plus the missing-target and malformed-args legs. Contract-only coverage: no GameMaker data.win fixture exists; only the FORM-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `extract_gamemaker_audio`

Extract the AUDO chunk's embedded audio files from a GameMaker data.win into an output directory under a target root, with a manifest: each entry is [u32 size][audio bytes], written only when its declared size equals its offset-table span

- Provider: `gamemaker` · class: `observe` ·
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
extract_gamemaker_audio({
  "output_dir": "<output dir under a target root>",
  "target": "<one GameMaker data.win file under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no GameMaker data.win (FORM) fixture exists; the graded call handed the tool the unity-nonbundle stand-in with an output_dir and it refused unsupported_target — 'target lacks the GameMaker FORM magic' — writing nothing.

### Output and verification

The AUDO chunk's embedded audio files from a GameMaker data.win, written to the output directory with a manifest: each entry is [u32 size][audio bytes], written only when its declared size equals its offset-table span.

Verify:
- Reconcile the manifest against inspect_gamemaker_datawin's AUDO counts for the same file.
- Check each written file's length against its declared size — the manifest records the span check per entry.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_gamemaker_datawin`** — censuses the data.win's chunks incl. AUDO counts. Extracting the audio files is this tool.
- **`extract_fsb5_audio (game audio skill)`** — subsound streams of an FMOD FSB5 bank. GameMaker AUDO entries are this tool.

### Failure modes

- An entry whose declared size differs from its offset-table span is not written — size disagreement is a refusal for that entry, not a truncation to fit.
- A non-FORM target refuses whole-call and writes nothing; there is no partial audio population from a foreign file.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_gamemaker_audio 4/4 PASS: the contract FORM-magic refusal (unsupported_target, nothing written), plus the missing-target and malformed-args legs. Contract-only coverage: no GameMaker data.win fixture exists; only the FORM-refusal contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

## Guardrails

- Preconditions: the target is a GameMaker data.win in hand, read as a FORM container — the chunk census runs before any audio extraction.
- Forbidden: extracting AUDO audio without the declared-size and span check; reporting chunk counts the FORM walk did not produce; treating a non-FORM target as a data.win variant instead of a refusal.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the data.win census (FORM chunks, GEN8 names, STRG table, counts) and the extracted AUDO audio with its manifest.
- Homes: the calling lane's record home; this skill writes nothing of its own; extracted audio lands in the output directory named by the call, the original data.win never modified.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: extracted audio verifies against the AUDO chunk's declared sizes and spans, and the manifest reconciles entry for entry against the census.
- Failure output: the tool's refusal verbatim, naming the target it failed on
