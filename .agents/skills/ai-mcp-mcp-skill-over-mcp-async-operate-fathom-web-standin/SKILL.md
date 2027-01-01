---
name: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin
description: >-
  Work fathom's web pack: inspect HAR captures (inventory plus derived
  payload-exposure flags), and run the stand-in lifecycle — record a site's
  answers into a digest-sealed fathom-standin/1 recording (credential-shaped
  headers dropped at record time), verify it, replay it as a loopback-only
  mock server, and stop it with served/refused counts. web_notion_tree is
  covered on its pre-fetch refusal contracts only; no positive extraction is
  proven. Covers 6 fathom tools (full section each). Use when a HAR capture
  must be inventoried and its payload exposures assessed, a site's answers
  recorded into a replayable stand-in, a recording verified, or a verified
  recording replayed locally and stopped with its counts. A public Notion
  page's tree reaches only web_notion_tree's proven contracts. Trigger
  keywords: inspect_web_capture, web_notion_tree, web_standin_record,
  web_standin_start, web_standin_stop, web_standin_verify, HAR inventory,
  payload exposure, fathom-standin, stand-in recording, mock replay.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - inspect_web_capture
    - web_notion_tree
    - web_standin_record
    - web_standin_start
    - web_standin_stop
    - web_standin_verify
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom web stand-in — HAR capture inspection and the record/verify/replay lifecycle

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two halves with one discipline: never trust a capture's own claims. `inspect_web_capture` reads a HAR file and derives its exposure flags from the entries — its envelope is always partial, because the mitmproxy provenance unknown is always recorded. The stand-in half is a lifecycle with a singular state slot: `web_standin_record` writes a recording whose bodies are digest-pinned and whose credential-shaped headers are dropped at record time; `web_standin_verify` recomputes every digest before the recording is believed; `web_standin_start` re-verifies at load and binds replay to 127.0.0.1 only; `web_standin_stop` closes the slot and reports what the replay actually did. `web_notion_tree` belongs to the pack but stands on refusal contracts alone — its gate is proven, its extraction is not, and the workflow says so.

## The workflow — how the family composes

1. **Existing capture → `inspect_web_capture`**: read the har_inventory first, then the payload_exposure findings in source order with their entry indexes. Carry status partial + the mitmproxy_captures unknown in every citation. An empty HAR is a valid zero. Non-HAR JSON refuses unsupported_target — do not force it.
2. **New recording → `web_standin_record`** (observe-class: allow_tools entry required): HTTPS base URL, or plain HTTP on loopback only; request paths absolute, methods upper-case, 1–64 requests, a plain *.json recording name. Read dropped_headers in the result — dropped credential-shaped headers are a property of the recording, never content to recover from it.
3. **`web_standin_verify` before any replay**: valid + format/version + entries + digest from the verify result, never from the recording file's own header. A mutated recording fails here (and again at start's load check) and is quarantined — never re-record over the same name to manufacture a pass.
4. **`web_standin_start`** (execute-class): one replay at a time, process-wide. Confirm the returned URL is 127.0.0.1 with an ephemeral port. A second start refuses until stop — that refusal names the order, follow it.
5. **`web_standin_stop`** always closes the lifecycle: report stopped true with the served/refused counts (the suite grades 0/0 — no in-eval replay traffic exists — so counts from a live session are read as observed, not graded). Stop with nothing running refuses; it is never a silent no-op.
6. **`web_notion_tree` — contracts only**: observe-class default-deny; HTTPS Notion hosts only (whole-label host match), no userinfo/port, caps narrow-only (max_pages ≤ 64). Every proven eval fires pre-fetch; a successful tree extraction has NO graded ground truth in this suite, so a tree returned by a live call is reported as ungraded output, never as suite-proven.

Stop conditions: any traversal name ('../…') refuses across record/verify — names are plain *.json inside the stand-in dir, full stop; any digest disagreement stops the lifecycle at verify/start until the recording is re-made from its origin.

## `inspect_web_capture`

HAR capture reading: request/response inventory and payload exposure

- Provider: `web` · class: `read` ·
  profile packs: `web` (and `full`)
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
inspect_web_capture({
  "target": "@ref:har-basic/capture.har"
})
```

Suite eval call args (web suite, inspect_web_capture__har-basic, RUN 2026-12-19, probe-web): the har-basic fixture holds 2 entries — GET https://example.test/a -> 200 text/html with body text; POST http://example.test/login?token=abc123 with postData -> 404 application/json (605 B).

### Output and verification

An evidence envelope with one observed har_inventory finding (entries examined/total — 2/2 on the fixture — with method, mime, and status-class counts: GET+POST, 2xx+4xx) followed by derived payload_exposure findings in source order, one per flag class that fires, each naming entry indexes: cleartext_http [1], credentials_in_url [1], request_body_captured [1], response_body_captured [0] on the fixture. The subject is the capture file itself (sha256/size). Envelope status is 'partial' because the mitmproxy_captures unknown is ALWAYS recorded — that is the contract, not a defect in the capture. An empty-but-valid HAR (log.entries []) succeeds with exactly the inventory finding, zero exposure flags, and coverage 0/0. Read-class; the file is read, never replayed.

Verify:
- Carry status partial + the mitmproxy_captures unknown when citing an inventory — the envelope never claims the capture's provenance beyond the file.
- Exposure findings are derived from the entries: check each flag's entry indexes against the inventory before acting on an exposure claim.
- An empty HAR is a valid zero, not a broken capture: one finding, no flags, coverage 0/0.

### Near-miss neighbours — when NOT to use this tool

- **`web_standin_record (this skill)`** — RECORDS a live site's answers into a stand-in recording (network egress, observe-class). Reading an existing HAR capture file is this tool.
- **`web_standin_verify (this skill)`** — verifies a fathom-standin/1 recording's digests. A HAR file is not a stand-in recording.

### Failure modes

- Valid JSON that is not HAR 1.2 ({hello: true}, no log.entries): unsupported_target 'not a HAR 1.2 document: log.entries is missing or not an array' — no inventory is fabricated.
- Missing capture path: target_unavailable naming the unresolvable target.

### Proof

Proof: fathom eval suite web.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 31/31 PASS (primo mirror `evals/suites/web.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-web.json`). inspect_web_capture 4/4 PASS: the 2-entry fixture's inventory and all four payload_exposure flags (with entry indexes) are exact, the empty HAR succeeds as a valid zero, and non-HAR JSON / missing file each refuse by name..

---
## `web_notion_tree`

Extract one public Notion page's complete block tree: the root page and every child page recursively, returned as deterministic markdown plus a per-page block census with a SHA-256 digest. Public pages on Notion hosts only; bounded by named caps, with truncation reported, never silent

- Provider: `web` · class: `observe` ·
  profile packs: `web` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `include_raw` | boolean | no | Also return the merged block map under `blocks` (default false) |
| `max_depth` | integer | no | Child-page depth to walk (default and hard cap: WEB_DEPTH_MAX) |
| `max_pages` | integer | no | Pages to fetch at most (default and hard cap: WEB_PAGES_MAX) |
| `url` | string | yes | A public Notion page URL (notion.so, notion.site, or a *.notion.site workspace) |

Worked example (from the tool's probe/eval fixtures):

```json
web_notion_tree({
  "url": "https://noggi3d.notion.site/Some-Page-36a2ccea40b1809cb319cbf3a8792508"
})
```

Suite eval call args (web suite, web_notion_tree__adv-default-deny, RUN 2026-12-19, probe-web): the URL is the one the suite's refusal evals use. There is NO positive suite eval for this tool — a positive run needs live egress to a public Notion page whose content is not hash-pinnable — so every example here is a refusal-contract call, and the args above are the default-deny eval's.

### Output and verification

REFUSAL-CONTRACT ONLY — no positive run is proven. The live schema describes the intended result (one public Notion page's complete block tree — root page plus every child page recursively — as deterministic markdown with a per-page block census and a SHA-256 digest, optionally the merged block map under include_raw, bounded by max_pages/max_depth caps with truncation reported, never silent), but the suite graded only the six pre-fetch refusal contracts below; this skill claims nothing about a successful extraction's shape beyond the schema's own description. Observe-class and default-deny: an allow_tools entry is required before any validation or fetch.

Verify:
- Treat every refusal below as pre-fetch: if a call fails with one of them, no page was fetched and no tree exists to cite.
- Do not cite a Notion tree from this tool until a positive run exists — the contract evals prove the gate, not the extraction.
- Caps only narrow: max_pages above 64 is a refusal, not a negotiation.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_web_capture (this skill)`** — reads an existing HAR capture file under a target root. A live public Notion page fetched over HTTPS is this tool.
- **`web_standin_record (this skill)`** — records a bounded request list from one base URL into a replayable stand-in. A Notion page's block tree as markdown is this tool.

### Failure modes

- Default-deny: observe-class — with no allow_tools entry, access_denied ('tool 'web_notion_tree' is observe-class and default-deny…') before any URL validation or fetch.
- Non-Notion HTTPS host: invalid_request 'page host "example.com" is not a Notion host (notion.so, notion.site, or a *.notion.site workspace)' before any fetch. Suffix-lookalike host (notion.site.evil.com): the same refusal — host matching is on whole labels, never substrings.
- Plain HTTP on a genuine Notion host: invalid_request 'web_notion_tree reads public pages over HTTPS only'.
- URL carrying userinfo: invalid_request 'carries a userinfo or port component; refused' — the lane has no credential slot by design.
- max_pages above the hard cap WEB_PAGES_MAX (64): invalid_request "argument 'max_pages' must be within 1..=64 (got 100000)" — a caller may only narrow a bound, never widen it.

### Proof

Proof: fathom eval suite web.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 31/31 PASS (primo mirror `evals/suites/web.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-web.json`). web_notion_tree 6/6 PASS: REFUSAL-CONTRACT ONLY: all six PASS evals fire before any fetch — the observe-class default-deny, non-Notion host, HTTP scheme, lookalike host, userinfo URL, and the max_pages hard cap. No positive eval exists (a positive run needs live egress to a public Notion page whose content is not hash-pinnable); the extraction happy path is unproven and is not claimed..

---
## `web_standin_record`

Record a site's network answers into a versioned standin.json under the web state dir: fetch a bounded list of requests from one base URL (HTTPS, or HTTP on loopback only) with an owned curl child, store status, kept headers and exact body bytes with SHA-256 digests, and drop credential-shaped response headers at record time

- Provider: `web` · class: `observe` ·
  profile packs: `web` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `base_url` | string | yes | Base URL the requests are made against (https, or http on a loopback host) |
| `name` | string | no | Recording file name inside the stand-in dir (plain *.json name; default standin.json) |
| `requests` | array | yes | Requests to record, in order: {method, path (path-and-query starting with '/'), body (optional text)} |

Worked example (from the tool's probe/eval fixtures):

```json
web_standin_record({
  "base_url": "http://127.0.0.1:18741",
  "requests": [
    {
      "method": "GET",
      "path": "/hello.txt"
    }
  ]
})
```

Suite eval call args (web suite, web_standin_record__loopback-origin, RUN 2026-12-19, probe-web): environment-bound to the deterministic loopback origin serving the origin-site fixture on 127.0.0.1:18741 (body 'hello stand-in\n', 15 B). The set's lifecycle-chain eval runs record -> verify -> start -> stop in one sandbox.

### Output and verification

A fathom-standin/1 recording written under the web state dir (name defaults to standin.json; a plain *.json name only): per request, in order — status, kept headers, exact body bytes with body_sha256 (fixture: GET /hello.txt, 200, 15 B, body_sha256 c5734a25…), and the recording's digest (normalized: the origin's Date header is a kept header and enters the digest). Credential-shaped response headers are DROPPED at record time, never stored — dropped_headers counts them (0 on the fixture, which sends none). Requests are bounded 1..=64. Base URL discipline: HTTPS anywhere, or plain HTTP on loopback only (fixtures). Observe-class (network egress), default-deny.

Verify:
- Run web_standin_verify on the just-written recording before any replay — record success is not verification.
- Check dropped_headers: a non-zero count means credential-shaped headers arrived and were dropped; the recording must never be quoted as containing them.
- A recording's digest is per-recording (kept headers, including Date, enter it) — compare digests only through web_standin_verify, not across recordings.

### Near-miss neighbours — when NOT to use this tool

- **`web_standin_start (this skill)`** — replays an existing verified recording as a loopback mock server. Creating the recording is this tool.
- **`inspect_web_capture (this skill)`** — reads a HAR capture someone else made. Recording fresh answers from a base URL is this tool.

### Failure modes

- Plain HTTP to a non-loopback host: invalid_request 'stand-in recording over plain HTTP is loopback-only (fixtures); … is not a loopback URL — use HTTPS' before any fetch.
- Request path not starting with '/': invalid_request ('must be an absolute path-and-query beginning with a single '/…'). Lower-case method: invalid_request 'stand-in request method "get" must be upper-case ASCII'. Both before any fetch.
- Empty requests list: invalid_request 'a stand-in recording takes 1..=64 requests (got 0)' — a zero-entry recording is never written.
- Traversal recording name ('../evil.json'): invalid_request before any fetch — the recorder can never write outside the stand-in dir.
- Default-deny: observe-class — without an allow_tools entry, access_denied before any validation or fetch.

### Proof

Proof: fathom eval suite web.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 31/31 PASS (primo mirror `evals/suites/web.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-web.json`). web_standin_record 8/8 PASS: the loopback recording is exact (one entry, 200, 15 B, body SHA-256 pinned, dropped_headers 0), the full record -> verify -> start -> stop lifecycle chain passes in one sandbox, and the six pre-fetch refusals (non-loopback HTTP, relative path, lower-case method, empty requests, traversal name, default-deny) each refuse by name..

---
## `web_standin_start`

Start replaying one verified standin.json as a local mock server bound to 127.0.0.1 on an ephemeral port; recorded answers are served byte-for-byte, unknown paths get a 404 naming the nearest recorded paths. Refuses a mutated recording and refuses if a replay server is already running

- Provider: `web` · class: `execute` ·
  profile packs: `web` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `name` | string | yes | Recording file name inside the stand-in dir (plain *.json name) |

Worked example (from the tool's probe/eval fixtures):

```json
web_standin_start({
  "name": "standin.json"
})
```

Suite eval call args (web suite, web_standin_start__replay-start-stop, RUN 2026-12-19, probe-web2): the seeded standin-valid recording (2 entries) sits in the sandbox stand-in dir under this name. Port and URL are volatile and normalized in the suite.

### Output and verification

Replay of one verified recording as a local mock server bound to 127.0.0.1 on an ephemeral port: the result reports the entry count (2 on the seeded fixture) and the loopback URL. Recorded answers are served byte-for-byte; unknown paths get a 404 naming the nearest recorded paths (schema description — the suite grades no replay traffic: the runner has no in-eval HTTP client step, so served/refused counts above 0 are not graded). The replay slot is process-wide and singular. Execute-class, default-deny. A recording is load-verified at start: a mutated recording is never replayed.

Verify:
- Verify the recording (web_standin_verify) before starting it — start re-checks, but the verify result is the citable record.
- Confirm the returned URL's host is 127.0.0.1 — replay never binds a non-loopback address.
- Always close the lifecycle with web_standin_stop and read its served/refused counts; a forgotten replay holds the singular slot.

### Near-miss neighbours — when NOT to use this tool

- **`web_standin_record (this skill)`** — creates the recording from a live base URL. Replaying an existing recording is this tool.
- **`web_standin_verify (this skill)`** — checks a recording's digests without serving anything. Verification is a precondition of replay, not a substitute for it.

### Failure modes

- Second start while one is running: invalid_request 'a stand-in replay server is already running; call web_standin_stop first' — the slot is singular.
- Tampered recording: invalid_request at the load/verify step ('the recording has been mutated') — never replayed.
- Missing recording: execution_failure 'cannot read the stand-in file …' — no server is started.
- Default-deny: execute-class — without an allow_tools entry, access_denied even for a valid seeded recording.

### Proof

Proof: fathom eval suite web.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 31/31 PASS (primo mirror `evals/suites/web.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-web.json`). web_standin_start 5/5 PASS: start binds 127.0.0.1 on an ephemeral port reporting the seeded recording's 2 entries and stop completes the pair, and double-start / tampered / missing / default-deny each refuse by name with no server started..

---
## `web_standin_stop`

Stop the running stand-in replay server and report how many answers it served and how many requests it refused

- Provider: `web` · class: `execute` ·
  profile packs: `web` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

No arguments. Call with an empty object `{}`.

Worked example (from the tool's probe/eval fixtures):

```json
web_standin_stop({})
```

Suite eval call args (web suite, web_standin_stop__stop-after-start, RUN 2026-12-19, probe-web2): no arguments — the tool addresses the singular running replay. Setup started the replay from the seeded standin-valid recording in the same sandbox.

### Output and verification

Stops the running stand-in replay server and reports stopped true with the served and refused counts accumulated over the replay's life (0/0 in every suite run — no replay traffic can be generated inside an eval, so counts above 0 are not graded). Execute-class, default-deny. Stop is a state-checked act, not a no-op: with nothing running it refuses.

Verify:
- Report the confirmed stop (stopped true + counts), not just the stop request.
- A served/refused count is the only evidence of what the replay did — read it before the slot is reused.

### Near-miss neighbours — when NOT to use this tool

- **`web_standin_start (this skill)`** — starts the replay this tool stops; the pair share the singular process-wide slot.

### Failure modes

- Stop with no replay running: invalid_request 'no stand-in replay server is running' — never a silent no-op success.
- Default-deny: execute-class — without an allow_tools entry, access_denied before the running-state check.

### Proof

Proof: fathom eval suite web.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 31/31 PASS (primo mirror `evals/suites/web.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-web.json`). web_standin_stop 3/3 PASS: stop after a setup start reports stopped true with served 0 / refused 0, stop-before-start refuses as a state violation (not a no-op), and the execute-class default-deny fires before the state check..

---
## `web_standin_verify`

Verify one recorded standin.json in the stand-in dir: format and version, every body digest, and the file digest. A mutated recording fails with a typed refusal and is never replayed

- Provider: `web` · class: `read` ·
  profile packs: `web` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `name` | string | yes | Recording file name inside the stand-in dir (plain *.json name) |

Worked example (from the tool's probe/eval fixtures):

```json
web_standin_verify({
  "name": "standin.json"
})
```

Suite eval call args (web suite, web_standin_verify__valid-recording, RUN 2026-12-19, probe-web): the standin-valid fixture (fathom-standin/1, 2 entries, base_url http://127.0.0.1:18741) is seeded into the sandbox state dir under this name; its digest was computed by the standin.rs compute_digest algorithm and reproduced byte-identically by the fixture generator.

### Output and verification

A verification result for one recording in the stand-in dir: valid true, format 'fathom-standin', version 1, entries (2 on the fixture), dropped_headers (0), and the file digest (fixture pinned at 17589950…) — format and version, every body digest, and the file digest are all recomputed, not trusted from the file's own claims. Read-class. A mutated recording fails verification and is never reported valid and never replayed (web_standin_start re-checks at load).

Verify:
- Cite valid + entries + digest from the verify result, never from the recording file's own header claims.
- A recording that fails verify is evidence of mutation — quarantine it; do not re-record over the same name to manufacture a pass.

### Near-miss neighbours — when NOT to use this tool

- **`web_standin_start (this skill)`** — replays a recording (and re-verifies at load). Checking a recording without serving it is this tool.
- **`inspect_web_capture (this skill)`** — inventories a HAR capture. A fathom-standin/1 recording's digest verification is this tool.

### Failure modes

- Missing recording: execution_failure 'cannot read the stand-in file …: No such file or directory' — never reported valid.
- Tampered recording (an entry's body_base64 replaced, digests untouched): invalid_request 'the recording has been mutated' — the recomputed body digest does not match body_sha256.
- Traversal name ('../evil.json'): invalid_request — names must be plain *.json file names, so an argument can never point the reader outside the stand-in dir.

### Proof

Proof: fathom eval suite web.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 31/31 PASS (primo mirror `evals/suites/web.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-web.json`). web_standin_verify 4/4 PASS: the seeded recording verifies clean with its generator-pinned digest, and missing / tampered / traversal-name inputs each refuse by name — a mutated recording is never reported valid..

## Guardrails

- Preconditions: the HAR capture or target site in hand is the one the task names, and a recording is verified (web_standin_verify) before it is replayed — replay serves verified recordings only.
- Forbidden: recording credential-shaped headers into a stand-in (they are dropped at record time by design — re-adding them defeats the seal); replaying a recording that has not verified, or binding the stand-in beyond loopback; claiming a positive Notion extraction — web_notion_tree is covered on its pre-fetch refusal contracts only, no positive extraction is proven.
- Stop conditions: verification fails on a recording — stop; it is not replayed on a stale or mismatched digest; or the stand-in's served/refused counts do not reconcile at stop — name the discrepancy.
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the web-pack artefacts — the HAR inventory with its derived payload-exposure flags, the digest-sealed fathom-standin/1 recording (credential-shaped headers dropped at record time), its verification result, and the replay's stop record with served/refused counts.
- Homes: the calling lane's record home; recordings land in the directory named by the call, originals never modified.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: a recording stands only on its digest seal plus a passing web_standin_verify for that identical recording; the stop record's counts reconcile against what the replay served.
- Failure output: the tool's refusal verbatim, naming the target it failed on
