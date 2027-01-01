---
name: ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio
description: >-
  Work a game's audio with fathom's audio family: header-only census of a tree's audio files, measured analysis of one audio file, the FSB5 container census, and the two FSB5 output routes — the native decoder and the stream extractor — whose PCM outputs are proven byte-identical. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_audio_tree`, `analyze_audio_file`, `census_fsb5_container`, `decode_fsb5`, `extract_fsb5_audio`, `census_bink_audio`. Use when a game tree's audio must be inventoried from headers, one audio file's measurements are needed, an FSB5 bank must be censused, or a bank's subsounds must be decoded or extracted to files. Trigger keywords: census_audio_tree, analyze_audio_file, census_fsb5_container, decode_fsb5, extract_fsb5_audio, FSB5, FMOD bank, audio census, WAV measurements, vgmstream branch, census_bink_audio, Bink Audio, ubulk, binka, ueba, MGAUDIO, .mga, mgAudioUnpack.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_audio_tree
    - analyze_audio_file
    - census_fsb5_container
    - decode_fsb5
    - extract_fsb5_audio
    - census_bink_audio
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom game audio — header census, single-file analysis, FSB5 census, decode, and extraction

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Five tools, one subject: the audio a game ships. The census tools read headers only and decode nothing; the analyser measures one file and labels every measured value derived, with its method; the FSB5 pair at the end are the two ways samples leave a bank — `decode_fsb5` natively and deterministically, `extract_fsb5_audio` as raw streams with an environment-conditioned external decode branch — and the eval suite proves their PCM outputs byte-identical, so the choice between them is about the deliverable's form, never about which bytes are true.

## The workflow — how the family composes

1. **`census_audio_tree`** over the tree (or one file): codec / channels / rate / duration from headers, categories from the tree's own path vocabulary. Nothing is decoded; an MP3 duration is a `cbr_estimate` and is cited as one.
2. **`analyze_audio_file`** when one file's *measurements* are the question: header facts plus, for WAV PCM, peak / RMS / crest / DC offset / silence map / zero-crossing rate / spectral summary — all derived, method stated. A container handed here is identified and routed onward, never measured.
3. **`census_fsb5_container`** before any bank is opened: per bank and subsound — codec, rate, sample count, duration, data offset/size, loop points. Concatenated banks (the Unity `.resource` form) walk in full.
4. **Output route — `decode_fsb5` by default**: the native decoder; PCM becomes WAV, Vorbis is reconstructed through the pinned FMOD setup table, other codecs are named `not_decoded`. Deterministic: same bank, same bytes, any machine.
5. **`extract_fsb5_audio` when raw streams are the deliverable**: PCM rewrapped as WAV, other codecs written raw, each raw stream offered to vgmstream-cli *only* when it is allowlisted and installed — and the manifest records which branch ran (`decode_status` plus the external-decode unknown). Never report a vgmstream decode the branch record does not show.
6. **`census_bink_audio`** for Unreal Bink Audio bulk data (.ubulk, standalone .binka/.ueba, IoStore type-2 chunks, or a tree of them): segment (SEEK) headers, frame-size tables and frame headers give segments, frames, channels, frame sizes and a duration range in samples — in seconds only at a caller-supplied sample_rate_hz, since the bulk header carries no sample rate. Nothing is decoded or played. An honest-partial answer (coverage examined 0 / total 0) on a foreign file is the contract, not a failure to retry.

## `census_audio_tree`

Census the audio files of a game tree (or one file): codec, channels, sample rate, and duration from headers only (WAV, Ogg Vorbis/Opus, MP3, M4A, FLAC), with voice/SFX/music categorisation from the game's own path vocabulary. Nothing is decoded or played

- Provider: `audio` · class: `observe` ·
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
census_audio_tree({
  "target": "<game tree dir (or one audio file) under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): the 5-file audio tree censuses from headers only — categories from the tree's own path vocabulary (bgm→music x2, se→sfx x1, voice→voice x2), codecs pcm x3 / mp3 x1 / unknown x1 (the non-audio file gets no fabricated codec), the WAV duration an exact header 1.0 s, the MP3 duration a `cbr_estimate`. Status is `partial`: a directory target carries no single subject hash, and the retention unknown is recorded, not hidden.

### Output and verification

One entry per audio file: codec, channels, sample rate, and duration — all from headers (WAV, Ogg Vorbis/Opus, MP3, M4A, FLAC) — with voice/SFX/music categorisation from the game's own path vocabulary, and by_category / by_codec rollups. Duration carries its basis: exact for WAV headers, `cbr_estimate` for MP3. Nothing is decoded or played.

Verify:
- Cite durations with their basis — a `cbr_estimate` is not a measured decode and must not enter a record as one.
- Check by_codec for `unknown` entries: a non-audio file in the tree is reported without a fabricated codec.
- Carry the envelope status: a directory census is `partial` with the retention unknown named — that is the honest shape, not a defect.

### Near-miss neighbours — when NOT to use this tool

- **`analyze_audio_file (this skill)`** — one file, measured: peak/RMS/crest/spectral facts. This census is headers over a tree and measures nothing.
- **`census_game_tree (games census skill)`** — the whole tree — engine, containers, all asset classes. This tool is the audio files only; pointed at a non-audio tree it returns an honest empty census.
- **`census_fsb5_container (this skill)`** — inside one FMOD bank: subsounds, offsets, loop points. Tree-level audio inventory is this tool; bank internals are that one.

### Failure modes

- A tree with no audio files returns an honest empty census (0 files, 0 entries) — not an error, and no bundle or text file is misclassified as audio.
- Files whose headers do not parse get codec `unknown`; the census never invents a codec or a duration for them.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). census_audio_tree 2/2 PASS: the header census exact (categories, codecs, duration bases, partial-with-retention-unknown), and the honest empty census on a non-audio tree.

---
## `analyze_audio_file`

Analyse one audio file: header facts (WAV, Ogg Vorbis/Opus, MP3, M4A, FLAC) plus, for WAV PCM, measured peak/RMS/crest/DC offset, a silence map, zero-crossing rate, and a spectral summary from a native FFT — all labelled derived with the method stated. Container magics (FSB5, ACB, HCA) are identified and pointed at their census tools. Nothing is played

- Provider: `audio` · class: `read` ·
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
analyze_audio_file({
  "target": "<one audio file under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): the F4 ground-truth WAV (1.000 s, 440 Hz sine, mono, 22050 Hz, 16-bit, amplitude 0.5 — computed independently of the tool in the seed battery, T2) measures exactly: peak 0.499969, RMS 0.353529, crest 1.414225, DC offset 0.0, 22050 frames, zero-crossing rate 879/s. Findings are exactly the header + measurements pair; status `complete`.

### Output and verification

Two findings at most: the header finding (format facts — WAV, Ogg Vorbis/Opus, MP3, M4A, FLAC — with basis `header`) and, for WAV PCM, the measurements finding (peak / RMS / crest factor / DC offset, silence map, zero-crossing rate, spectral summary from a native FFT) — every measured value labelled derived, with the method stated in the limitations. Container magics (FSB5, ACB, HCA) produce a single identification finding pointing at their census tools. Nothing is played.

Verify:
- Keep the two bases separate in any citation: header facts are read, measurements are derived — the finding says which is which.
- On a `partial` result, read `unknowns[]`: the withheld aspect is named (e.g. `measurements`), and no value may be quoted for it.
- A container identification is a routing result, not an analysis — do not quote measurements for a file that returned one.

### Near-miss neighbours — when NOT to use this tool

- **`census_audio_tree (this skill)`** — headers over a whole tree, no measurements. One file's measured facts are this tool; the tree inventory is that one.
- **`census_fsb5_container (this skill)`** — an FSB5 bank handed here is identified and pointed at its census — the tool's own limitations name it. Bank internals are never analysed as audio.
- **`census_media_file (art pack, pending evals)`** — a general media-file census. Audio-specific header + measurement analysis is this tool — note it lives in the games pack, not media.

### Failure modes

- A truncated WAV yields partial facts, NOT a refusal: the header finding survives (codec still read as pcm), the measurements are withheld, and an unknowns entry names the `measurements` aspect. Peak/RMS values are never fabricated for samples that could not be decoded.
- An FSB5/ACB/HCA container is identified (detected_format named) and pointed at its census tool — no measurement fields are emitted for container bytes.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). analyze_audio_file 3/3 PASS: measurements exact against the independent F4 ground truth, the truncated-WAV partial contract, and the FSB5 container routing.

---
## `census_fsb5_container`

Census one FMOD FSB5 container (a standalone bank or a Unity .resource holding several banks concatenated): per bank and subsound — codec, channels, sample rate, sample count, duration, data offset/size, name-table name, and loop points when the header carries them. Nothing is decoded or played

- Provider: `fmod` · class: `read` ·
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
census_fsb5_container({
  "target": "<FSB5 bank file (or Unity .resource) under a target root>"
})
```

Eval fixtures (games suite, RUN 2026-12-19): the hand-built PCM16 bank (one subsound: 2205 samples at 22050 Hz = 0.1 s, 4410 data bytes at offset 84, bank 4494 B) censuses exactly, status `complete`; the concatenated two-bank file (the form a Unity .resource takes) walks both banks — bank 2 at offset 4494 (2290 B), its subsound at absolute data offset 4578 with 1103 samples (0.05 s).

### Output and verification

Per bank and per subsound: codec, channels, sample rate, sample count, duration, data offset and size (absolute, not bank-relative), the name-table name, and loop points when the header carries them — for a standalone bank or the several banks concatenated in a Unity .resource. Nothing is decoded or played.

Verify:
- Reconcile bank_count / subsound_count and the offsets arithmetically — every number is a pure function of the header bytes.
- Check durations against sample_count / sample_rate; a mismatch is a finding against the bank, not a rounding note.
- For concatenated banks, confirm later subsounds' data offsets are absolute before routing an extraction.

### Near-miss neighbours — when NOT to use this tool

- **`decode_fsb5 (this skill)`** — decodes the bank's subsounds to WAV/Ogg. This census never decodes; census first, decode when samples are the deliverable.
- **`extract_fsb5_audio (this skill)`** — writes every subsound stream to files. The census is the read-only map of the same container.
- **`analyze_audio_file (this skill)`** — measures one plain audio file and only identifies an FSB5 as a container, pointing here. Bank internals are this tool.
- **`census_akpk_container (games pack, pending evals)`** — the Wwise AKPK container census — a different audio container family. FSB5 banks are this tool.

### Failure modes

- Bad FSB5 magic is a WHOLE-CALL refusal ('target does not start with the FSB5 magic') — no bank census is fabricated for a non-FSB5 target. The asymmetry with census_asset_tree's per-file findings is deliberate.
- The census decodes nothing: a subsound whose codec would fail to decode still censuses from its header.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). census_fsb5_container 3/3 PASS: single-bank and concatenated-bank censuses exact, and the bad-magic whole-call refusal.

---
## `decode_fsb5`

Decode an FMOD FSB5 container (one or more concatenated              banks) natively into an output directory under a target              root, with a manifest: PCM streams become WAV, Vorbis              streams are reconstructed into standard Ogg Vorbis and              decoded to PCM WAV through the pinned FMOD setup table              (a setup id the table does not carry is refused by              name), and all other codecs are named not_decoded

- Provider: `fmod` · class: `observe` ·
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
decode_fsb5({
  "output_dir": "<output dir under a target root>",
  "target": "<FSB5 bank file under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): the PCM bank decodes natively to a WAV whose sha256 (2f4b7a0b…) is identical to the WAV extract_fsb5_audio produces from the same fixture — the paired-leg byte-identity proof — with the pinned FMOD setup table's provenance recorded (161 entries, sha256 32aeaa6b…). Same fixture, same bytes, any machine, no external binary.

### Output and verification

Decoded audio files in the output directory plus a manifest: PCM streams become WAV; Vorbis streams are reconstructed into standard Ogg Vorbis and decoded to PCM WAV through the pinned FMOD setup table (its entry count and hash recorded as provenance); all other codecs are named `not_decoded` in the manifest. Concatenated banks decode in full. Coverage and status close the envelope.

Verify:
- Check the manifest's per-subsound disposition: decoded, or named `not_decoded` with its codec — never silently absent.
- Cite the setup table provenance (entries + hash) when a Vorbis decode enters a record; the table is part of the result's identity.
- Cross-check a PCM decode against extract_fsb5_audio's WAV for the same bank when both ran — the suite proves them byte-identical; a divergence is a defect, not a variant.

### Near-miss neighbours — when NOT to use this tool

- **`extract_fsb5_audio (this skill)`** — writes the raw streams (PCM rewrapped as WAV, other codecs raw) and offers them to vgmstream when allowlisted. Choose it for raw streams or the external-decode branch; choose this tool for a native, deterministic decode — their PCM WAVs are byte-identical.
- **`census_fsb5_container (this skill)`** — the header census of the same bank. Census first when only the map is needed; this tool when samples are the deliverable.

### Failure modes

- A non-FSB5 target (e.g. a WAV) is refused naming the FSB5 magic — foreign bytes are never force-fit through the setup table.
- A Vorbis setup id the pinned table does not carry is refused by name.
- Codecs outside PCM/Vorbis are named `not_decoded` in the manifest — a disposition, not a silent skip.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). decode_fsb5 2/2 PASS: the paired-leg byte-identity with extract_fsb5_audio, and the non-FSB5 refusal.

---
## `extract_fsb5_audio`

Extract every subsound stream of an FMOD FSB5 container (one or more concatenated banks) into an output directory under a target root, with a manifest: PCM streams are rewrapped as WAV, other codecs are written raw (FSB Vorbis is not a standalone Ogg), and when vgmstream-cli is allowlisted and installed each raw stream is also offered to it for decode

- Provider: `fmod` · class: `observe` ·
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
extract_fsb5_audio({
  "output_dir": "<output dir under a target root>",
  "target": "<FSB5 bank file under a target root>"
})
```

Eval fixture (games suite, RUN 2026-12-19): the PCM bank extracts one entry — a 4454-byte WAV (44-byte header + 4410 data bytes, sha256 2f4b7a0b…, identical to decode_fsb5's output) — with decode_status `not_attempted` and an 'external decode' unknown recording why no vgmstream decode ran: in the eval sandbox vgmstream-cli is never in allow_programs, so the recorded branch is deterministic. The branch note is part of the contract.

### Output and verification

Every subsound stream of the bank (concatenated banks included) written to the output directory, with a manifest: PCM streams rewrapped as WAV; other codecs written raw (FSB Vorbis is not a standalone Ogg); and, when vgmstream-cli is allowlisted and installed, each raw stream also offered to it for decode. Each entry records its decode_status, and an external-decode unknown records the branch when no external decode ran.

Verify:
- Read each entry's decode_status and the external-decode unknown before claiming any decode happened — the branch is environment-conditioned by design, and the manifest is the only evidence of which branch ran.
- Reconcile entries and bytes written against census_fsb5_container's subsound map for the same bank.
- For PCM, the WAV hash must equal decode_fsb5's for the same bank (paired-leg identity, proven in the suite).

### Near-miss neighbours — when NOT to use this tool

- **`decode_fsb5 (this skill)`** — the native decode route: no external binary, deterministic, Vorbis reconstructed through the pinned setup table. Choose it when the decoded samples are the deliverable and provenance matters; choose this tool for raw streams or the vgmstream branch.
- **`extract_unity_audio_clips (extraction family)`** — AudioClips inside a Unity *_Data directory (streamed bytes + their FSB5 census + decode). A standalone bank file is this tool.
- **`census_fsb5_container (this skill)`** — the read-only header census. Extract when files are the deliverable; census when the map is.

### Failure modes

- Bad FSB5 magic refuses the extraction whole-call, same as the census: no output population, no partial manifest of invented subsounds.
- The vgmstream branch is environment-conditioned BY DESIGN: without an allowlisted, installed vgmstream-cli, raw streams land raw with decode_status `not_attempted` — claiming a vgmstream decode that never ran is the failure this contract grades against.

### Proof

Proof: fathom eval suite games.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — twin-run 36/36 PASS (primo mirror `evals/suites/games.json`; results `evals/results/2026-12-19-0.9.9-games.json`). extract_fsb5_audio 2/2 PASS: the PCM extraction with its honest branch record (paired-leg WAV identity with decode_fsb5), and the bad-magic refusal.

---
## `census_bink_audio`

Census Unreal Engine Bink Audio bulk data (a .ubulk file, a standalone .binka/.ueba, IoStore type-2 chunks, or a tree of them): segment (SEEK) headers, frame-size tables and frame headers give segments, frames, channels, frame sizes and a duration range in samples — in seconds at a caller-supplied sample_rate_hz, since the bulk header carries no sample rate. Nothing is decoded or played

- Provider: `audio` · class: `read` ·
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
| `sample_rate_hz` | integer | no | Optional sample rate used only to express the header-derived duration range in seconds |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_bink_audio({
  "target": "<Bink Audio bulk file (.ubulk/.binka/.ueba) or tree under a target root>"
})
```

Eval probe (games-remainder suite, RUN 2026-12-19): probed against the FSB5 PCM bank fixture, the call succeeds with status `partial` and findings kinds ['bink_audio_census', 'entries'] with coverage examined 0 / total 0 — the honest-partial primary: the fixture carries no Bink segments, and the tool reports exactly that instead of inventing segment facts. A foreign text file answers the same honest way (status partial, coverage 0/0, mismatch in the findings).

### Output and verification

Findings kinds ['bink_audio_census', 'entries']: per segment (SEEK) header, frame-size table and frame header — segments, frames, channels, frame sizes, and a duration range in samples, expressed in seconds only at a caller-supplied sample_rate_hz. Coverage reports examined/total honestly (0/0 with status `partial` when the target carries no Bink segments). Nothing is decoded or played.

Verify:
- Reconcile segments/frames/channels against the segment headers — every number is a pure function of the bulk bytes.
- Cite durations as a sample range unless sample_rate_hz was supplied; seconds without a supplied rate are fabricated.
- Carry the coverage fields exactly: a 0/0 honest partial is the answer for a segment-free target, not a gap to fill.

### Near-miss neighbours — when NOT to use this tool

- **`census_fsb5_container (this skill)`** — the FMOD FSB5 bank census — a different container family. Bink Audio bulk data (Unreal) is this tool; FSB5 banks are that one.
- **`census_audio_tree (this skill)`** — header census of a tree's plain audio files. Bink bulk data is not plain audio files; its segment/frame structure is this tool.
- **`decode_fsb5 / extract_fsb5_audio (this skill)`** — they decode/extract FSB5 subsounds to files. This census decodes nothing and writes nothing — Bink segments are censused, never played or decoded, by this family.

### Failure modes

- A nonexistent target is a whole-call refusal coded `target_unavailable` — no census is fabricated for a file that could not be read.
- An empty argument object is refused `invalid_request`, naming the missing required `target`.
- The bulk header carries NO sample rate: durations are a range in samples, and seconds appear only when the caller supplies sample_rate_hz. Quoting seconds without a supplied rate fabricates a fact.
- A file with no Bink segments is an honest partial (coverage 0/0), not an error and not a census — do not retry it into a different answer or report segment facts for it.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`). census_bink_audio 4/4 PASS — with the honest-partial caveat stated plainly: the probed primary run returned status 'partial' with coverage examined 0 / total 0 on the FSB5 fixture (no Bink segments present), so the segment-positive path is schema-stated, not run-proven; the missing-target refusal, the wrong-format honest answer, and the malformed-args refusal are run-proven.

---
## MGAUDIO v1 — the identification route for `.mga` files

Not a tool: the identification route for a wrapper no fathom rung yet recognises. (Folded 2026-12-20; sources: `extraction-tooling-research-20261207/MGA-IDENTIFICATION.md`, confirmed by the correction at `re-completeness-audit-20261207/AUDIT.md` §1b. The wrapper-aware fathom audio rung is a separate decision — register G-30, a named BUILD XS–S with the census below as ground truth — and nothing here claims the rung exists.)

**Magic decides, not the extension.** Publicly, `.mga` dominantly means "Manga Document" (a renamed ZIP). No corpus `.mga` file is a ZIP. An `.mga` file that opens with the header below is **MGAUDIO v1**, a bespoke audio wrapper from one developer (Melting Girls, EHGLab); the earlier NO-ROUTE verdict on this format rested on searching for a published format by that name — none exists, because the name is the developer's own.

**The format** (specified by the title's own source — `game/assets.js`, function `mgAudioUnpack`, recovered from the same ASAR that carries the files):

- Header: 16 bytes = ASCII `MGAUDIO` + version byte `0x01` + 8 zero bytes (`4D 47 41 55 44 49 4F 01 00…`). One signature cluster, no variants.
- Payload: the original `.m4a` file verbatim, except its first `min(256, len)` bytes are XORed with a 16-byte key repeated cyclically (byte *i* XOR key[*i* mod 16]). Strip the header, undo the cyclic XOR, and the payload is a plain M4A.
- The developer's own header comment states the lineage: the scheme copies RPG Maker MV/MZ audio encryption (header + key-XOR of the leading bytes) and is explicitly *not* cryptography — a "don't casually copy" wrapper with a single unwrap site (`fetchAudio`) by design.

**Key handling.** The key is a per-title constant recovered from the title's own source at study time. It is seat-held only and is never written into any estate record or shipped artefact; an unwrap takes it as seat-supplied input, read from the source at run time and persisted nowhere. Do not hard-code it, and do not report the format unidentifiable because the key is absent from the record — its absence from records is the discipline, not a gap.

**Proof (Melting Girls, the only carrier in either corpus).** All 67 `.mga` files live inside `resources/app.asar`, under `game/assets/audio/` (30 BGM + 16 SFX + 21 voice). An independent re-derivation from the holding — unwrap implemented from the `mgAudioUnpack` spec, key parsed from `assets.js` at run time — gives **67/67**: header assert passes → unwrap → payload opens with a valid ISO-BMFF `ftyp` box (`M4A ` brand) → ffprobe reads **AAC** (67/67). Total duration **4,408.376 s — exactly the seat census of record**, reproduced by the independent implementation. Proving artefact: `sfx/hit.mga`, wrapped sha256 `fccb36d2…` (3,975 B) → unwrapped `hit.m4a` sha256 `a90fea47…` (3,959 B); ffprobe AAC, 44,100 Hz, mono, 0.577 s.

**Routing.** A `.mga` file handed to this family is identified by the route above and unwrapped seat-side for census through the existing audio paths — it is never measured as a plain audio file, never given a fabricated codec by `census_audio_tree`, and never reported as an unknown format on the strength of its extension.

## Guardrails

- Preconditions: the audio tree, single audio file, or FSB5 bank is in hand in the form the chosen tool reads (headers for the census; the bank itself for decode/extract).
- Forbidden: claiming decoded output from the header census — census measures headers, decode produces PCM; marking a class extracted on the extractor route without the byte-identity proof against the native decoder.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the audio censuses (header tree census, single-file measurements, FSB5 container census, Bink census) and the FSB5 outputs: native-decoder PCM and extracted streams.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: the two FSB5 output routes' PCM outputs are proven byte-identical before either is cited; census counts are deterministic over the same files.
- Failure output: the tool's refusal verbatim, naming the target it failed on
