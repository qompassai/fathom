---
name: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-cri
description: >-
  Operate fathom's CRI Middleware family: census and extract CRI Atom ACB cue sheets (@UTF tables, AFS2 wave archive), census CRI Sofdec USM containers (chunk walk, stream codecs, encrypted-payload naming), demux USM elementary streams verbatim, and repair USM VP9 streams into IVF. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_cri_acb`, `census_cri_usm`, `demux_cri_usm`, `extract_cri_acb`, `repair_cri_usm_vp9`. Use when a CRI Atom ACB cue sheet must be censused or its AFS2 streams extracted, a Sofdec USM container must be censused or demuxed, or a USM's VP9 streams must be repaired into IVF. Trigger keywords: census_cri_acb, census_cri_usm, demux_cri_usm, extract_cri_acb, repair_cri_usm_vp9, CRI, ACB, AFS2, USM, Sofdec, CRID, @UTF, VP9 repair, HCA.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_cri_acb
    - census_cri_usm
    - demux_cri_usm
    - extract_cri_acb
    - repair_cri_usm_vp9
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom CRI — ACB cue-sheet census/extraction and USM census, demux, VP9 repair

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two CRI containers, one flow per container, census always first. For audio: the ACB census reads the @UTF cue/waveform tables and the AFS2 inventory; extraction then writes those AFS2 streams verbatim (.hca/.adx/.bin by magic) — verbatim means undecodable-here, and no section in this skill calls an .hca stream playable audio. For video: the USM census walks the chunks and names each stream's codec — including a first-packet magic check that names encrypted or obfuscated payloads before anyone plans around them; demux writes elementary streams verbatim in FFmpeg's packet order; VP9 repair is the one transformative verb, stripping CRI framing and restoring tile_size prefixes by spec symbol decode, with unrepairable streams named in the manifest and no artifact written. Every CRI tool in this suite is contract-only (no @UTF or CRID fixture exists): the proven behaviour is the probed magic/header refusals, and the sections say so plainly.

## The workflow — how the family composes

1. **ACB flow — `census_cri_acb` first**: cue names, per-waveform metadata (channels, loop, rate, sample count), AFS2 entries with stream kinds. A target without the CRI @UTF magic is refused artifact_integrity_mismatch — that refusal is the contract on foreign bytes.
2. **`extract_cri_acb`** into the output directory: AFS2 streams verbatim by magic, manifest carrying the cue-name and waveform tables; reconcile the manifest against step 1's census. Streams are not decoded.
3. **USM flow — `census_cri_usm` first** (one container or a tree): chunk walk, per-stream codec/dimensions/totals, HCA presence, and the first-packet check naming encrypted/obfuscated payloads. A target without the CRID header is refused artifact_integrity_mismatch.
4. **`demux_cri_usm`** for the elementary streams: data packets concatenated verbatim in file order, with a manifest. Nothing is decoded, no decryption is attempted — Sofdec Prime and HCA streams come out verbatim and remain undecodable here.
5. **`repair_cri_usm_vp9`** only where step 3 showed VP9 streams: DKIF header and per-packet 12-byte frame headers stripped, missing tile_size f(32) prefixes restored by full spec symbol decode of each tile, IVF written; already-valid frames pass through unchanged, unrepairable streams are named with frame + reason and write nothing.

Discipline: the census verbs are read-class; the extraction/demux/repair verbs are Observe-class (default-deny until allowlist-named). Never route FSB5 bytes here — the games audio skill's census_fsb5_container is their reader, and these tools refuse them by magic.

## `census_cri_acb`

Census one CRI Atom ACB cue sheet: the @UTF tables (cue names and per-waveform CRI metadata — channels, loop flag, sample rate, sample count) and the embedded AFS2 wave archive's entries with their stream kinds. Nothing is decoded or played

- Provider: `cri` · class: `read` ·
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
census_cri_acb({
  "target": "<one CRI Atom ACB cue sheet under a target root>"
})
```

Suite call args (contract eval census_cri_acb__contract-primary): {"target": "@ref:fsb5-pcm-bank/bank.fsb"} — an FSB5 bank, because no CRI @UTF (ACB) fixture exists; the graded behaviour is the @UTF magic refusal below.

### Output and verification

One ACB cue sheet censused from its @UTF tables: cue names and per-waveform CRI metadata (channels, loop flag, sample rate, sample count), plus the embedded AFS2 wave archive's entries with their stream kinds. Nothing is decoded or played. Read-class.

Verify:
- Census before extract_cri_acb: the cue/waveform tables here are what the extraction manifest must carry and reconcile against.

### Near-miss neighbours — when NOT to use this tool

- **`extract_cri_acb (this skill)`** — writes the AFS2 streams this census inventories, verbatim. Census first.
- **`census_fsb5_container (games audio skill)`** — the FMOD FSB5 bank census — the correct reader for FSB5 bytes, which this tool refuses by magic.
- **`census_cri_usm (this skill)`** — the CRI VIDEO container census. An ACB audio cue sheet is this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no CRI @UTF (ACB) fixture exists; the probed behaviour on a foreign file is an artifact_integrity_mismatch refusal — "target does not start with the CRI @UTF magic". No cue table is fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_cri_acb 4/4 PASS: CONTRACT-ONLY coverage — no cue sheet was censused: the graded contract is the probed artifact_integrity_mismatch @UTF-magic refusal, plus the missing-target, wrong-format, and malformed-args refusals. The @UTF/AFS2 census happy path is unproven by this suite.

---
## `census_cri_usm`

Census one CRI Sofdec USM container (or a tree of them): the chunk walk, per-stream codec, dimensions, frame/sample totals and durations from the stream-header @UTF tables, packet counts and payload sizes, HCA presence, and a first-packet codec-magic check that names encrypted or obfuscated payloads. Nothing is decoded or decrypted

- Provider: `cri` · class: `read` ·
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
census_cri_usm({
  "target": "<one CRI Sofdec USM container (or a tree of them) under a target root>"
})
```

Suite call args (contract eval census_cri_usm__contract-primary): {"target": "@ref:fsb5-pcm-bank/bank.fsb"} — an FSB5 bank, because no CRI USM (CRID) fixture exists; the graded behaviour is the header refusal below.

### Output and verification

One USM container (or a tree) censused: the chunk walk, per-stream codec, dimensions, frame/sample totals and durations from the stream-header @UTF tables, packet counts and payload sizes, HCA presence, and a first-packet codec-magic check that names encrypted or obfuscated payloads. Nothing is decoded or decrypted. Read-class.

Verify:
- Read the first-packet magic check before planning any demux: a payload named encrypted/obfuscated will demux verbatim and remain undecodable — that is stated up front, not discovered later.
- Census before demux_cri_usm / repair_cri_usm_vp9: stream codecs and dimensions here decide which of those verbs even applies (VP9 repair only for VP9 streams).

### Near-miss neighbours — when NOT to use this tool

- **`demux_cri_usm (this skill)`** — writes the elementary streams this census walks. Census first, demux second.
- **`repair_cri_usm_vp9 (this skill)`** — the VP9-stream repair route, producing IVF. A read-only container census is this tool.
- **`census_cri_acb (this skill)`** — the CRI AUDIO cue-sheet census. A Sofdec video container is this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no CRI USM (CRID) fixture exists; the probed behaviour on a foreign file is an artifact_integrity_mismatch refusal — "missing CRID container header". No chunk walk is fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_cri_usm 4/4 PASS: CONTRACT-ONLY coverage — no USM was censused: the graded contract is the probed artifact_integrity_mismatch CRID-header refusal, plus the missing-target, wrong-format, and malformed-args refusals. The chunk-walk census happy path is unproven by this suite.

---
## `demux_cri_usm`

Demux one CRI Sofdec USM container into its elementary streams under an output directory: each stream's data packets concatenated verbatim, in file order (the packet sequence FFmpeg's USM demuxer emits), with a manifest. Nothing is decoded and no decryption is attempted; Sofdec Prime and HCA streams extract verbatim and remain undecodable here

- Provider: `cri` · class: `observe` ·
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
demux_cri_usm({
  "target": "<one CRI Sofdec USM container under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (contract eval demux_cri_usm__contract-primary): {"target": "@ref:unity-nonbundle/notabundle.bin", "output_dir": "@work:out"} — a non-USM file, because no CRID fixture exists; the graded behaviour is the header refusal below.

### Output and verification

The USM's elementary streams written under the output directory: each stream's data packets concatenated verbatim, in file order (the packet sequence FFmpeg's USM demuxer emits), with a manifest. Nothing is decoded and no decryption is attempted; Sofdec Prime and HCA streams extract verbatim and remain undecodable here. Observe-class: default-deny until allowlist-named.

Verify:
- Report streams as VERBATIM extractions: a demuxed HCA or Sofdec Prime stream is not playable audio/video, and the manifest does not claim otherwise.
- Reconcile the manifest's streams against census_cri_usm's per-stream census of the same container.

### Near-miss neighbours — when NOT to use this tool

- **`repair_cri_usm_vp9 (this skill)`** — repairs VP9 streams into playable IVF. A verbatim demux of every stream is this tool.
- **`census_cri_usm (this skill)`** — the read-only chunk/codec census that precedes any demux.
- **`extract_cri_acb (this skill)`** — AFS2 stream extraction from an ACB cue sheet. USM demux is this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no CRI USM (CRID) fixture exists; the probed behaviour on a foreign file is an artifact_integrity_mismatch refusal — "missing CRID container header". No streams are fabricated and nothing is written.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). demux_cri_usm 4/4 PASS: CONTRACT-ONLY coverage — no USM was demuxed: the graded contract is the probed artifact_integrity_mismatch CRID-header refusal, plus the missing-target, wrong-format, and malformed-args refusals. The verbatim-demux happy path is unproven by this suite.

---
## `extract_cri_acb`

Extract the embedded AFS2 wave archive's streams from a CRI Atom ACB into an output directory under a target root, verbatim (.hca/.adx/.bin by magic), with a manifest carrying the cue-name and waveform tables. Streams are not decoded

- Provider: `cri` · class: `observe` ·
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
extract_cri_acb({
  "target": "<one CRI Atom ACB cue sheet under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (contract eval extract_cri_acb__contract-primary): {"target": "@ref:unity-nonbundle/notabundle.bin", "output_dir": "@work:out"} — a non-ACB file, because no @UTF fixture exists; the graded behaviour is the magic refusal below.

### Output and verification

The ACB's embedded AFS2 wave archive streams written verbatim into the output directory (.hca/.adx/.bin by magic), with a manifest carrying the cue-name and waveform tables. Streams are not decoded. Observe-class: default-deny until allowlist-named.

Verify:
- Reconcile the manifest's cue-name/waveform tables against census_cri_acb's census of the same file.
- Verbatim means verbatim: an .hca stream on disk is CRI audio data, not a decoded WAV — do not report it as playable audio.

### Near-miss neighbours — when NOT to use this tool

- **`census_cri_acb (this skill)`** — the read-only @UTF/AFS2 census that precedes extraction.
- **`demux_cri_usm (this skill)`** — USM elementary-stream demux. ACB/AFS2 extraction is this tool.
- **`extract_fsb5_audio (games audio skill)`** — FMOD bank stream extraction. CRI ACB streams are this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no CRI @UTF (ACB) fixture exists; the probed behaviour on a foreign file is an artifact_integrity_mismatch refusal — "target does not start with the CRI @UTF magic". Nothing is written.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_cri_acb 4/4 PASS: CONTRACT-ONLY coverage — no AFS2 streams were extracted: the graded contract is the probed artifact_integrity_mismatch @UTF-magic refusal, plus the missing-target, wrong-format, and malformed-args refusals. The verbatim-extraction happy path is unproven by this suite.

---
## `repair_cri_usm_vp9`

Repair the VP9 streams of one CRI Sofdec USM container: strip the CRI per-packet framing (the leading DKIF stream header and each packet's 12-byte frame header), restore any missing tile_size f(32) prefixes by deriving each tile's byte size from a full spec symbol decode of the tile itself, and write the repaired streams as IVF under an output directory with a manifest. Frames whose prefixes already verify pass through unchanged; a stream that cannot be repaired is named in the manifest with the failing frame and reason, and writes no artifact

- Provider: `cri` · class: `observe` ·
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
repair_cri_usm_vp9({
  "target": "<one CRI Sofdec USM container with VP9 streams under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (contract eval repair_cri_usm_vp9__contract-primary): {"target": "@ref:unity-nonbundle/notabundle.bin", "output_dir": "@work:out"} — a non-USM file, because no CRID fixture exists; the graded behaviour is the header refusal below.

### Output and verification

Repaired VP9 streams as IVF under the output directory, with a manifest: the CRI per-packet framing is stripped (the leading DKIF stream header and each packet's 12-byte frame header), and any missing tile_size f(32) prefixes are restored by deriving each tile's byte size from a full spec symbol decode of the tile itself. Frames whose prefixes already verify pass through unchanged; a stream that cannot be repaired is named in the manifest with the failing frame and reason, and writes no artifact. Observe-class: default-deny until allowlist-named.

Verify:
- Read the manifest per stream: pass-through, repaired, and named-unrepairable are three different outcomes — only the first two produce IVF.
- Confirm from census_cri_usm that the stream is actually VP9 before choosing this verb; repair is codec-specific.

### Near-miss neighbours — when NOT to use this tool

- **`demux_cri_usm (this skill)`** — verbatim elementary streams, unrepaired. Playable IVF from VP9 streams is this tool.
- **`census_cri_usm (this skill)`** — the read-only census that identifies the VP9 streams in the first place.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no CRI USM (CRID) fixture exists; the probed behaviour on a foreign file is an artifact_integrity_mismatch refusal — "missing CRID container header". No IVF is fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). repair_cri_usm_vp9 4/4 PASS: CONTRACT-ONLY coverage — no VP9 stream was repaired: the graded contract is the probed artifact_integrity_mismatch CRID-header refusal, plus the missing-target, wrong-format, and malformed-args refusals. The framing-strip/tile-prefix-repair happy path is unproven by this suite.

## Guardrails

- Preconditions: the CRI artefact in hand is the one the task names (an Atom ACB cue sheet or a Sofdec USM container), and its census runs before any extraction, demux, or repair is reported.
- Forbidden: reporting extracted AFS2 streams the census did not account for; presenting a demuxed stream as re-encoded (demux is verbatim); naming an encrypted USM payload as decrypted — encryption is named, never silently passed; repairing a VP9 stream the census did not identify as VP9.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the CRI readings and artefacts — the ACB cue-sheet census (@UTF tables, AFS2 wave archive) and its extracted streams, the USM container census (chunk walk, stream codecs, encrypted payloads named), verbatim demuxed elementary streams, and USM VP9 streams repaired into IVF.
- Homes: the calling lane's record home; this skill writes nothing of its own; extracted, demuxed, and repaired artefacts land in the output directory named by the call, originals never modified.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: extracted and demuxed bytes verify against the container's own census (chunk spans and declared sizes); a repaired IVF is carried only for streams the census identified as VP9.
- Failure output: the tool's refusal verbatim, naming the target it failed on
