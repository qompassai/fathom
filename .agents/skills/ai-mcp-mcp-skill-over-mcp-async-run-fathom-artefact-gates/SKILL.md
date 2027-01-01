---
name: ai-mcp-mcp-skill-over-mcp-async-run-fathom-artefact-gates
description: >-
  Run fathom's three read-only artefact gates of record: the GGUF intake gate (pinned gguf-radar), the model-artefact gate (model_gate.py), and the serve-verdict census (serve-gate/1, P-11). Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `scan_gguf_artifact`, `scan_model_artifact`, `scan_serve_verdict`. Use when a model artefact must be gated before any load, a GGUF must be scanned, or a serve run's verdict artefact must be classified VALID or INVALID before its output is trusted. Trigger keywords: scan_gguf_artifact, scan_model_artifact, scan_serve_verdict, gguf-radar, model_gate, intake gate, serve verdict, P-11.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - scan_gguf_artifact
    - scan_model_artifact
    - scan_serve_verdict
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom artefact gates — GGUF, model, and serve-verdict scans

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Three fail-closed, static-only gates. None of them loads the artefact it judges. Each returns a verdict that is the record: PASS admits, anything else quarantines or refuses, and ERROR is a verdict, not an excuse to proceed. Choosing the right gate is the main skill — the near-miss sections below carry the routing.

## `scan_gguf_artifact`

Run the GGUF intake gate (the pinned gguf-radar) over one artefact: a fail-closed PASS / SUSPICIOUS / FAIL / ERROR verdict with the gate's per-file report; static analysis only, the artefact is never loaded

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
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
scan_gguf_artifact({
  "target": "<artefact path under a target root>"
})
```

Probe (2026-12-19): a 45-byte text file returned a success envelope whose finding carries the gguf-radar report — gate `gguf-radar` 0.1.4 (program sha256 recorded), exit_code 1, gate_verdict `ERROR`, error "Invalid GGUF magic: b'tiny'". The gate ran and fail-closed on a non-GGUF file; the tool envelope succeeding is not the gate passing.

### Output and verification

Standard envelope with `subject{path, sha256, size_bytes}` and one finding whose facts name the gate, its program path + sha256 + version, exit code, duration, the fail-closed verdict (PASS / SUSPICIOUS / FAIL / ERROR), and the gate's per-file report.

Verify:
- Read `gate_verdict` inside the finding, not the envelope status — envelope `complete` with verdict ERROR is a refused artefact, fully processed.
- The gate program's sha256 is in the finding: the verdict is attributable to a pinned gate build (gguf-radar 0.1.4 at probe time).

### Near-miss neighbours — when NOT to use this tool

- **`scan_model_artifact`** — the model gate defers GGUF inputs to gguf-radar — running a GGUF through scan_model_artifact routes it here anyway, with an extra hop. GGUF → this tool directly.
- **`census tools (games/media packs)`** — a census describes an artefact; this gate judges it. A file can be perfectly censused and still FAIL the gate.

### Failure modes

- Nonexistent target → error envelope `target_unavailable` (category `unavailable`), probed verbatim — distinct from a gate verdict: the gate never ran.
- Static analysis only: the artefact is never loaded. A PASS is a gate verdict on the file's structure, not a runtime safety proof.
- ERROR is a verdict class, not a tool failure: fail-closed means ERROR admits nothing.

### Proof

Proof: fathom eval suite core.json (fathom-evals/1.1), RUN 2026-12-19 against 0.9.9 — 44 evals, 41 PASS, 3 FAIL kept as contract findings (primo mirror evals/suites/core.json, branch pax/fathom-evals-20261219; results evals/results/2026-12-19-0.9.9-core.json). scan_gguf_artifact 7/7 PASS.

---
## `scan_model_artifact`

Run the model-artefact intake gate (model_gate.py, the standing gate of record) over one artefact: static analysis only, GGUF inputs deferred to gguf-radar; a fail-closed PASS / SUSPICIOUS / FAIL / ERROR verdict with the gate's findings

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `expected_sha256` | string | no | Expected SHA-256 of the artefact; the gate refuses a mismatch |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
scan_model_artifact({
  "expected_sha256": "<optional sha256 the gate must match>",
  "target": "<artefact path under a target root>"
})
```

Probe (2026-12-19): a 45-byte text file → verdict `SUSPICIOUS`, format `unknown`, hash_status `UNVERIFIED-HASH`, inner finding `format-unrecognised` (severity warn). An unrecognised format is SUSPICIOUS, never PASS — fail-closed by construction.

### Output and verification

Standard envelope with `subject{path, sha256, size_bytes}` and a `gate_verdict` finding: gate identity (model_gate.py, program sha256), exit code, duration, verdict (PASS / SUSPICIOUS / FAIL / ERROR), detected format, hash status, and the gate's findings.

Verify:
- Supply `expected_sha256` whenever the artefact's hash is known from its source record — the gate refuses a mismatch, which is the cheapest provenance check in the flow.
- Read the inner findings, not just the verdict word: SUSPICIOUS carries its reason (e.g. format-unrecognised) and the reason is what routes the artefact.

### Near-miss neighbours — when NOT to use this tool

- **`scan_gguf_artifact`** — GGUF inputs belong to gguf-radar. This gate defers them; calling it on a .gguf is the extra hop, not the gate of record for that format.
- **`scan_serve_verdict`** — that census classifies a serve RUN's verdict artefact (serve-gate/1); this gate judges a model artefact itself. Different subjects, different verdicts.

### Failure modes

- Missing `target` → `invalid_request` (probed verbatim).
- An `expected_sha256` mismatch is a refusal, not a FAIL verdict — the gate will not judge a file that is not the file you named.
- GGUF inputs are deferred to gguf-radar (see scan_gguf_artifact); other formats get this gate's own handlers.

### Proof

Proof: fathom eval suite core.json (fathom-evals/1.1), RUN 2026-12-19 against 0.9.9 — 44 evals, 41 PASS, 3 FAIL kept as contract findings (primo mirror evals/suites/core.json, branch pax/fathom-evals-20261219; results evals/results/2026-12-19-0.9.9-core.json). scan_model_artifact 6/6 PASS.

---
## `scan_serve_verdict`

Census one serve-verdict artefact (serve-gate/1, PREVENTION P-11):              classify the run VALID or INVALID under P-5 (absent, stale, malformed,              or declared-INVALID artefacts all classify INVALID, each with its              reason class), returning the artefact by reference plus its sha256.              The same census core serves the A2A verdict exchange.

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `max_age_s` | integer | no | Freshness bound in seconds: a verdict older than this classifies INVALID (stale) |
| `path` | string | yes | Path to the verdict artefact, under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
scan_serve_verdict({
  "max_age_s": 3600,
  "path": "<verdict artefact path under a target root>"
})
```

Probe (2026-12-19): a hand-written JSON claiming serve-gate/1 → `classification:"INVALID"`, `reason_class:"schema"`, reason "artefact schema is None, not serve-gate/1", with the artefact's sha256 returned. A nonexistent path → also a success envelope: INVALID, `reason_class:"absent"`. Absence is a classification under P-5, never a call error.

### Output and verification

Standard envelope with one `serve_verdict` finding: `present`, `classification` (VALID / INVALID), `reason_class` (absent / stale / malformed / schema / declared-invalid…), the reason, the run_id when present, the artefact sha256, and the run's recorded fields (arm, binary sha256, results sha256, finished time, age) or nulls.

Verify:
- Read `reason_class` with the classification: INVALID-by-absent and INVALID-by-schema are different operational facts (no run vs a bad artefact).
- Set `max_age_s` whenever freshness matters — without it, an old VALID artefact classifies on its content alone.

### Near-miss neighbours — when NOT to use this tool

- **`scan_model_artifact`** — that gate judges a model artefact; this census classifies the artefact a serve RUN left behind (serve-gate/1). Scanning the model tells you nothing about whether a particular run was valid.

### Failure modes

- There is no error path for a missing artefact: P-5 classifies absent as INVALID by design. Do not wrap the call expecting an exception to catch.
- A VALID classification is about the artefact's schema, freshness, and self-declared verdict — it attests the run's record, not the quality of what the run produced.

### Proof

Proof: fathom eval suite core.json (fathom-evals/1.1), RUN 2026-12-19 against 0.9.9 — 44 evals, 41 PASS, 3 FAIL kept as contract findings (primo mirror evals/suites/core.json, branch pax/fathom-evals-20261219; results evals/results/2026-12-19-0.9.9-core.json). scan_serve_verdict 9/9 PASS.

## Guardrails

- Preconditions: the artefact in hand is the one the task names and the gate chosen matches its class — GGUF to the pinned gguf-radar gate, other model artefacts to the model gate, serve-verdict artefacts to the serve-gate census; choosing the gate is the main skill.
- Forbidden: loading an artefact any gate has not passed — every gate is static-only and fail-closed, and no gate loads what it judges; proceeding on an ERROR verdict as if it were a PASS; routing an artefact through a gate of the wrong class to obtain a softer verdict.
- Stop conditions: any verdict other than PASS (SUSPICIOUS, FAIL, ERROR, INVALID) — stop that artefact's flow and name the verdict; the verdict is the record.
- Owner-escalation acts: admitting a quarantined artefact, and overriding a gate verdict, are Owner acts, never lane acts.

## Outputs

- Artefacts: the gate verdicts of record — the GGUF gate's per-file report, the model gate's verdict, and the serve-verdict census classifying a serve run VALID or INVALID, each quoted exactly as returned.
- Homes: the calling lane's record home; quarantined artefacts move only under the estate's intake discipline, never by this skill.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: a verdict stands on the gate's own report for that identical artefact (hash-bound); a verdict for a different file or run is never carried over.
- Failure output: the tool's refusal verbatim, naming the target it failed on
