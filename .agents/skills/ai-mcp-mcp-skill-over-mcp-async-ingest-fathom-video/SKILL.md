---
name: ai-mcp-mcp-skill-over-mcp-async-ingest-fathom-video
description: >-
  Run fathom's media-ingest family: ingest one YouTube video into the digest-bound ingest store, read retained ingests by summary, paged inventory, or frame payload, delete ingests as an operator act, and work the Danbooru leg — screen-gated capture into the danbooru-re quarantine, then hash-re-verified observation of a retained capture. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `capture_danbooru_media`, `delete_video_ingest`, `ingest_youtube_video`, `observe_captured_media`, `read_video_ingest`. Use when a YouTube video must be ingested or a retained ingest read, paged, or deleted, or a Danbooru post must be captured behind its screen gate into quarantine or a retained capture observed. Trigger keywords: ingest_youtube_video, read_video_ingest, delete_video_ingest, capture_danbooru_media, observe_captured_media, video ingest, ingest store, danbooru capture, screen gate, danbooru-re quarantine, media observation.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - capture_danbooru_media
    - delete_video_ingest
    - ingest_youtube_video
    - observe_captured_media
    - read_video_ingest
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom video ingest — YouTube ingest lifecycle and the Danbooru capture quarantine

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two stores, one discipline: nothing enters either store unverified, and nothing in either store is read back without its digest being recomputed. The YouTube leg retains a digest-bound ingest document (metadata, transcripts, frames, coverage gaps) that read_video_ingest serves in slices and delete_video_ingest removes by exactly one selector. The Danbooru leg is gated before any network byte moves: a screen record inside the quarantine must clear the post, the quarantine must be the directory literally named danbooru-re, and observation re-hashes the captured media against its capture record on every load. Refusals are typed and fail-closed throughout — excluded, unscreened, tampered, and malformed are different refusals, and each is the record. Coverage honesty: ingest_youtube_video's happy path is environment-bound (no yt-dlp on the probed host) and is covered by its refusal contract only; the retained-store half of the family is graded in full.

## The workflow — how the family composes

1. **Ingest — `ingest_youtube_video`** with one URL. The grammar is closed: allowlisted YouTube hosts only, a resolvable 11-character video id, no userinfo, never a playlist. On success the video is retained as a digest-bound ingest document; on this estate's probed host the fetcher (yt-dlp) is not installed, so a valid URL ends in provider_unavailable and retains nothing — read the error code, never assume an ingest exists.
2. **Read — `read_video_ingest`**: summary first (counts per inventory, document_digest, subject sha256, no payloads), then page only the inventory the question needs (`inventory` + `limit`/`offset`, reading examined-vs-total coverage), or pull one frame by `frame_key` (its hash is re-verified before the payload is served). Every load recomputes the document digest; a tampered store refuses evidence_integrity_mismatch instead of serving edited contents.
3. **Guide hand-off**: a retained ingest is the input to `build_video_guide` (measure skill) — compose there, not here; this family's reader never authors steps.
4. **Delete — `delete_video_ingest`**, the operator verb: exactly one selector (`ingest_id` XOR media `target`); both or neither refuses and deletes nothing, an unretained subject refuses rather than silently succeeding, and the deletion is confirmed by a re-read that fails 'no retained ingest'. Execute-class and default-deny despite the schema's destructiveHint=false.
5. **Danbooru capture — `capture_danbooru_media`**: the screen record must live inside the quarantine, the quarantine directory must be named `danbooru-re` under a target root, and the post's verdict must be CLEARED (pin it with `screen_sha256`). Excluded → screen_excluded, unscreened → screen_missing, bad hash → screen_hash_mismatch, unrecognised verdict → screen_malformed, screen outside the fence → screen_outside_quarantine — all before any fetch. Capture identity is timestamp-derived and volatile: never carry a capture_id or media hash from one run into another's record.
6. **Observe — `observe_captured_media`** over a retained capture_id in its quarantine: the media hash is re-verified first, then the media-observation/1 record is written (motion / character / object / audio classes). Carry its status honestly — lane v1 returns partial with named unknowns, and partial is the finding, not a defect to soften.

Routing: an id that is path-shaped is refused by its validator before any store is touched, in every tool here — never work around an id refusal by passing a path. Observe-class tools (capture, ingest, observe) and the execute-class delete are default-deny without allow_tools entries; an access_denied is a configuration fact, not an argument error.

## `capture_danbooru_media`

Capture one screen-cleared Danbooru post's media into the named quarantine (danbooru-re) and write its provenance record; the D-555/D-874 screen verdict is verified before any fetch, excluded or unscreened posts are refused typed, Danbooru requests are spaced >=2s and stop on HTTP 429

- Provider: `video` · class: `observe` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `post_id` | integer | yes | The Danbooru post id to capture |
| `quarantine_dir` | string | yes | Path of the quarantine directory (must be named danbooru-re and sit under a configured target root) |
| `screen_path` | string | yes | Path of the screen record (verdicts JSON) inside the quarantine, absolute or relative to it |
| `screen_sha256` | string | no | Optional expected SHA-256 of the screen record; a mismatch refuses before any fetch |

Worked example (from the tool's probe/eval fixtures):

```json
capture_danbooru_media({
  "post_id": 12345,
  "quarantine_dir": "@ref:media-capture/danbooru-re",
  "screen_path": "@ref:media-capture/danbooru-re/screen/screen.json"
})
```

Suite call args (cleared-live-capture eval, RUN 2026-12-19): the fixture screen record clears post 12345. This is the suite's one live-network eval — the fetcher reached danbooru.donmai.us on primo; volatile capture identity (capture_id, timestamps, fetched-media hash/size) is normalized away and never asserted.

### Output and verification

On a cleared screen: a danbooru_capture finding for the post (status complete, coverage 1/1) plus the screen_gate finding recording verdict CLEARED and the screen record's sha256. The capture lands only inside the named quarantine (a directory literally named danbooru-re under a target root) with its provenance record. Observe-class and default-deny: without an allow_tools entry the call refuses access_denied before the screen gate or any network byte.

Verify:
- Read the screen_gate finding, not just the capture: verdict must be CLEARED and its sha256 must be the screen record you intended (pass screen_sha256 to pin it).
- Confirm the capture record lives inside the danbooru-re quarantine — no media may land in an ordinary output directory.
- Never assert capture_id / record_digest / fetched-media hash from a prior run: identity is timestamp-derived and the live post's bytes can change.

### Near-miss neighbours — when NOT to use this tool

- **`observe_captured_media (this skill)`** — reads a capture already in quarantine and writes its media-observation/1 record. Capturing (fetch + provenance) is this tool; observing a retained capture is that one.
- **`ingest_youtube_video (this skill)`** — ingests a YouTube URL into the ingest store. A Danbooru post goes through the screen gate and quarantine, never the YouTube path.
- **`read_video_ingest (this skill)`** — reads retained YouTube ingests. Captures are not ingests and are not readable through it.

### Failure modes

- EXCLUDED post in the screen record: access_denied, refusal_code screen_excluded, before any fetch.
- Post with no screen verdict: invalid_request, refusal_code screen_missing — the screen never defaults to cleared.
- screen_sha256 mismatch: evidence_integrity_mismatch, refusal_code screen_hash_mismatch, before the verdict is read.
- Unrecognised verdict value in the screen record: invalid_request, refusal_code screen_malformed — malformed is not missing.
- screen_path outside the quarantine: access_denied, refusal_code screen_outside_quarantine.
- Quarantine directory not named danbooru-re: access_denied naming the fence rule.

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). capture_danbooru_media 8/8 PASS: the live cleared capture contract (screen gate CLEARED, coverage 1/1, volatile identity normalized) plus seven offline refusal legs — excluded, unscreened, screen-hash mismatch, malformed screen, screen outside quarantine, wrong quarantine name, and default-deny.

---
## `delete_video_ingest`

Delete a retained video ingest by ingest_id, or every ingest of one subject by media target (operator verb)

- Provider: `video` · class: `execute` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `ingest_id` | string | no | — |
| `target` | string | no | Media path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
delete_video_ingest({
  "ingest_id": "vi_eb755be5a9c4916d"
})
```

Suite call args (by-id-then-read-fails eval): deletes the seeded digest-bound ingest; a following read_video_ingest of the same id in the same sandbox fails 'no retained ingest', proving the delete is real. The alternative selector is exactly one media target path instead of the id.

### Output and verification

A deleted finding binding the ingest id and the subject sha256 (by-id form), or, for the by-target form, documents_removed (1 for the seeded subject) with the subject sha256; coverage 1/1 exhaustive. The document and its payload are removed from the store. Execute-class and default-deny despite destructiveHint=false in the live schema — treat as a destructive operator verb.

Verify:
- Supply exactly one selector: ingest_id XOR target — both or neither is refused and deletes nothing.
- Confirm the deletion by reading the id afterwards: the read must fail 'no retained ingest'. A reported deletion without that check is unverified.
- Check documents_removed / the subject sha256 in the finding against the subject you intended to delete.

### Near-miss neighbours — when NOT to use this tool

- **`read_video_ingest (this skill)`** — reads a retained ingest without removing it. Deletion is this operator verb only.
- **`delete_reconstruction_proof (core prove skill)`** — deletes a stored reconstruction proof. Ingest deletion is this tool; proof deletion is that one.

### Failure modes

- Both selectors supplied, or neither: invalid_request 'supply exactly one of ingest_id or target'; nothing is deleted.
- By-target delete of a subject with no retained ingest: invalid_request 'no ingest is retained for this subject' — never a silent success.
- Without an allow_tools entry: access_denied (execute-class default-deny) and the seeded ingest survives untouched.

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). delete_video_ingest 6/6 PASS: by-id deletion proven real by the failing re-read, by-target deletion (documents_removed 1), both/neither-selector refusals, unknown-subject refusal, and the execute-class default-deny leg.

---
## `ingest_youtube_video`

Ingest one public YouTube video: metadata pre-flight, media fetch, caption/ASR transcripts, frame sampling, retained as a digest-bound ingest document

- Provider: `video` · class: `observe` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `url` | string | yes | A youtube.com /watch, /shorts, /live, or youtu.be URL |

Worked example (from the tool's probe/eval fixtures):

```json
ingest_youtube_video({
  "url": "https://www.youtube.com/watch?v=s9f9oa3Ae6c"
})
```

Suite call args (valid-url-contract eval). CONTRACT-ONLY coverage: on the 0.9.9 baseline host yt-dlp is not installed, so this grammar-valid watch URL passes URL validation, reaches the fetch provider, and fails provider_unavailable 'cannot start yt-dlp' retaining nothing. No suite eval exercises a real end-to-end YouTube ingest.

### Output and verification

Coverage is refusal-contract only — no happy-path output is proven. The schema/spec contract for a successful call is a retained digest-bound ingest document (metadata pre-flight, media fetch, caption/ASR transcripts, frame sampling) readable via read_video_ingest; on the probed host the actual output is the provider_unavailable refusal and an empty store. Do not present the contract shape as a run result.

Verify:
- Check the error code before anything else: provider_unavailable 'cannot start yt-dlp' means the URL was valid but no ingest exists — never report an ingest_id from such a call.
- After any claimed success, verify with read_video_ingest: the summary must bind the subject and document_digest.
- Validate the URL against the closed grammar yourself first: allowlisted host, a resolvable 11-char video id, no userinfo, not playlist-only.

### Near-miss neighbours — when NOT to use this tool

- **`read_video_ingest (this skill)`** — reads an already-retained ingest. Creating one from a URL is this tool.
- **`capture_danbooru_media (this skill)`** — captures a screen-cleared Danbooru post into quarantine. YouTube URLs are this tool; Danbooru posts are that one, behind a different gate.
- **`build_video_guide (measure skill)`** — composes a procedure guide over a retained ingest. It consumes ingests; it never fetches video.

### Failure modes

- URL with userinfo: invalid_request 'URLs with userinfo are refused' before any child process — credentials never ride an ingest URL.
- Non-allowlisted host (e.g. vimeo.com): invalid_request naming the host; the host grammar is closed (youtube.com, www/m.youtube.com, youtu.be).
- Playlist-only /watch URL with no 'v' parameter: invalid_request — a playlist is not ingestible.
- youtu.be id not exactly 11 characters of [A-Za-z0-9_-]: invalid_request naming the id grammar.
- Fetcher unavailable (yt-dlp not installed on the probed host): provider_unavailable, nothing retained.
- Without an allow_tools entry: access_denied (observe-class default-deny) before URL handling.

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). ingest_youtube_video 6/6 PASS — refusal-contract coverage only, stated plainly: the happy path is EXEMPT-WITH-REASON (yt-dlp not installed on primo at the 0.9.9 baseline and the fetch needs network egress); the 6 PASS are the probed provider_unavailable contract on a grammar-valid URL plus five refusal legs (userinfo, non-YouTube host, playlist-only, bad video id, default-deny). No end-to-end ingest is proven.

---
## `observe_captured_media`

Observe one captured Danbooru post inside its quarantine and write a media-observation/1 record: motion grammar, character/expression timeline, object candidates, and silent audio descriptors; the media hash is re-verified against the capture record first

- Provider: `video` · class: `observe` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `capture_id` | string | yes | The capture id returned by capture_danbooru_media |
| `quarantine_dir` | string | yes | Path of the quarantine directory holding the capture |

Worked example (from the tool's probe/eval fixtures):

```json
observe_captured_media({
  "capture_id": "dc_7920c37cb6e5a0fa",
  "quarantine_dir": "@ref:media-capture/danbooru-re"
})
```

Suite call args (seeded-capture eval): observation over the seeded capture (synthetic clip, tags 'visor_cap blush fixture_character', rating s). Graded over the seeded capture only — capture identity is timestamp-derived, so the suite cannot chain an in-suite capture into this tool by name.

### Output and verification

A media-observation/1 record as the media_observation finding: the media hash is re-verified against the capture record first, then 36 frames are sampled; classes motion / character / object / audio, lane and content_label general, status partial — the two unknowns are honest lane-v1 limits (no face state inferable from the tags; no landmark estimator in lane v1). Motion reads camera wide_or_moving_motion with a 0.5 s loop period; exactly 1 object candidate (the visor_cap tag); audio present false (the clip has no audio stream).

Verify:
- Carry status partial and its two unknowns explicitly — a partial observation presented as complete is a misreport.
- Check the class summaries individually (motion / object count / audio presence) rather than quoting a headline.
- The observation is only as good as the hash re-verification: an evidence_integrity_mismatch means no observation ran, not that one ran unreliably.

### Near-miss neighbours — when NOT to use this tool

- **`capture_danbooru_media (this skill)`** — fetches and retains the capture. Observation consumes a retained capture_id; it never fetches.
- **`census_animation_techniques (measure skill)`** — censuses animation technique axes of a local video file. A quarantined capture's content observation (motion/character/object/audio classes) is this tool.
- **`read_video_ingest (this skill)`** — reads YouTube ingests. Captures live in the quarantine store and are read by observation, not by the ingest reader.

### Failure modes

- Well-formed capture id naming nothing in the quarantine: invalid_request 'no retained capture' naming the id.
- Path-shaped capture id ('../escape'): invalid_request 'is not a generated capture id' — the validator fires before the quarantine is read and the id is never resolved as a path.
- Media swapped after capture: load re-hashes on every load and refuses evidence_integrity_mismatch — observation never runs over unverified media.
- Without an allow_tools entry: access_denied (observe-class default-deny); the quarantine is not read.

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). observe_captured_media 5/5 PASS: the seeded-capture observation (hash re-verified, 36 frames, four classes, honest partial with two lane-v1 unknowns), unknown-capture and malformed-id refusals, the tampered-media integrity refusal, and default-deny.

---
## `read_video_ingest`

Read a retained video ingest: summary (no payloads), one paged inventory, or one frame payload by frame_key

- Provider: `video` · class: `read` ·
  profile packs: `media` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `frame_key` | string | no | — |
| `ingest_id` | string | yes | — |
| `inventory` | string (enum: chapters, coverage_gaps, demonstration_events, frames, metadata, transcript_disagreements, transcript_spans) | no | — |
| `limit` | integer | no | — |
| `offset` | integer | no | — |

Worked example (from the tool's probe/eval fixtures):

```json
read_video_ingest({
  "ingest_id": "vi_eb755be5a9c4916d"
})
```

Suite call args (summary eval): the seeded digest-bound ingest reads back as a summary. Other proven forms: {ingest_id, inventory: 'transcript_spans', limit: 1, offset: 1} pages one span; {ingest_id, inventory: 'metadata'} returns per-field facts; {ingest_id, frame_key: 'f_0001'} returns one frame payload.

### Output and verification

Default: an ingest_summary finding (document_digest 367ac348…, status complete, inventory counts chapters 0 / coverage_gaps 1 / demonstration_events 2 / frames 2 / transcript_disagreements 0 / transcript_spans 2, coverage 4/4 exhaustive, subject sha256 a2913d7c… at relative path media-clip.mp4) with no payloads — no transcript text, no frame bytes. With inventory: paged findings of that one inventory (examined/total coverage, exhaustive when the page reaches the end); metadata returns one metadata_fact per field. With frame_key: the frame_payload finding, payload hash re-verified against the frame record before the base64 is served (seeded f_0001: 2x2 PNG, 77 B, sha256 f78324a3…, timestamp 100 ms).

Verify:
- Start from the summary and check inventory counts before paging — page only the inventory the question needs.
- Read coverage (examined vs total, exhaustive flag) on every paged read; a non-exhaustive page is not the whole inventory.
- Cite document_digest and subject sha256 from the summary when naming an ingest in a record — the id alone is the locator, the digest is the identity.

### Near-miss neighbours — when NOT to use this tool

- **`build_video_guide (measure skill)`** — composes/revises/reads procedure guides over an ingest. Reading the ingest's own inventories is this tool; the guide is a separate retained artefact with its own id.
- **`delete_video_ingest (this skill)`** — the operator delete. Reading never removes anything.
- **`observe_captured_media (this skill)`** — observes Danbooru captures in quarantine. Retained YouTube ingests are read here.

### Failure modes

- Well-formed id naming nothing retained: invalid_request 'no retained ingest' naming the id — never an empty summary.
- Path-shaped id ('../escape'): invalid_request 'is not a generated ingest id' before the store is touched; the store scan cannot be steered outside its root.
- Document edited after digesting: load recomputes the digest on every load and refuses evidence_integrity_mismatch — a modified store is never quietly repaired or read.
- limit 0 (bound is 1..=20000, PAGE_LIMIT_MAX): resource_constraint before any inventory is read; 0 is never treated as unbounded.
- Inventory name outside the readable set: invalid_request listing the readable inventories; no fallback to the summary view.

### Proof

Proof: fathom eval suite media.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 60/60 PASS (primo mirror `evals/suites/media.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-media.json`). read_video_ingest 9/9 PASS: summary with exact inventory counts and no payloads, paged transcript_spans, per-field metadata facts, hash-re-verified frame payload, and five refusal legs (unknown id, malformed/path-shaped id, tampered document, limit 0, bad inventory name).

## Guardrails

- Preconditions: the ingest target is named exactly (the YouTube video, or the Danbooru post), and a Danbooru capture passes its screen gate before it enters the danbooru-re quarantine.
- Forbidden: capturing a Danbooru post the screen gate has not cleared — the quarantine exists because the gate is the contract; deleting an ingest as anything but an operator act (delete_video_ingest is never a cleanup shortcut); observing a retained capture without its hash re-verification.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: deleting a retained ingest is an operator act; widening the capture screen's criteria stays an Owner act.

## Outputs

- Artefacts: the ingest records — the digest-bound ingest of a YouTube video, reads of retained ingests (summary, paged inventory, frame payload), and hash-re-verified observations of retained Danbooru captures in quarantine.
- Homes: the fathom ingest store of record; Danbooru captures land only in the danbooru-re quarantine, never in a general media home.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: an ingest reads back by its digest; a retained capture is observed only after its hash re-verifies against the capture record.
- Failure output: the tool's refusal verbatim, naming the target it failed on
