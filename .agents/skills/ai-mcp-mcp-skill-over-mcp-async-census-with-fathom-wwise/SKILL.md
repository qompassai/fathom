---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-wwise
description: >-
  Census Wwise AKPK packages with fathom's two read-class Wwise tools: the container census (header/table reconciliation, language table, per-bank chunk inventory, wem tables) and the event→sound graph census (HIRC objects, Event Actions, wem resolution, cross-bank references). Covers 2 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_akpk_container`, `census_akpk_event_graph`. Use when a Wwise AKPK package (.pck) must be inventoried — its banks, chunks, languages, and wem tables — or its event→sound graph must be censused to learn which events resolve to which wem media and which references leave the package. Trigger keywords: census_akpk_container, census_akpk_event_graph, Wwise, AKPK, pck, sound bank, HIRC, wem, event graph, BKHD.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_akpk_container
    - census_akpk_event_graph
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Wwise census — AKPK container inventory and event→sound graph

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Both tools are read-only censuses of the same package, at two grains, and the order matters: the container census establishes the population (banks, chunks, wem tables) that the event graph's resolutions are then checked against. Identification is by the AKPK magic, never by extension — handed foreign bytes, both tools refuse unsupported_target and name the magic they actually saw (the refusal even routes FSB5 bytes to their FSB5 census and GDPC bytes to the Godot PCK census). Nothing here decodes or plays a wem or HCA payload. Both tools are contract-only in the suite — no AKPK fixture exists — so the proven behaviour is the probed magic refusal, stated plainly in each section.

## The workflow — how the family composes

1. **`census_akpk_container` first**: header and table reconciliation, the language table, per-bank chunk inventory (BKHD/DIDX/DATA/HIRC and siblings) with DIDX embedded-wem entries and HIRC event counts, and the loose/external wem table inventory with computed offsets. This is the population claim.
2. **`census_akpk_event_graph`** over the same package: every bank accounted parsed / unsupported_version / failed-with-reason (BKHD version 135 is the parsed generation), every Event with its Actions, playable targets expanded through containers to wem file ids, sizes, and locations (embedded / loose / external / not_in_container), cross-bank references named as external_refs, STID bank-name tables.
3. **Reconcile**: every wem the graph resolves must exist in step 1's tables at the stated location, and every bank in step 1's inventory must carry one of step 2's three dispositions. A mismatch is a finding about the package, not a discrepancy to average away.

Discipline: both verbs are read-class and write nothing. A target whose magic is not AKPK is refused by name — do not retry it as another container's census unless the refusal's own routing names that reader.

## `census_akpk_container`

Census one Wwise AKPK package (a .pck container of .bnk sound banks and .wem media, identified by its AKPK magic, never by extension): header and table reconciliation, the language table, per-bank chunk inventory (BKHD/DIDX/DATA/ HIRC and sibling sections) with DIDX embedded-wem entries and HIRC event counts, and the loose/external wem table inventory with computed offsets. Nothing is decoded or played

- Provider: `wwise` · class: `read` ·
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
census_akpk_container({
  "target": "<one Wwise AKPK package (.pck) under a target root>"
})
```

Suite call args (contract eval census_akpk_container__contract-primary): {"target": "@ref:fsb5-pcm-bank/bank.fsb"} — an FSB5 bank, because no AKPK fixture exists; the graded behaviour is the magic refusal below, which also names the correct reader for the bytes actually supplied.

### Output and verification

One AKPK package censused by its AKPK magic (never by extension): header and table reconciliation, the language table, per-bank chunk inventory (BKHD/DIDX/DATA/HIRC and sibling sections) with DIDX embedded-wem entries and HIRC event counts, and the loose/external wem table inventory with computed offsets. Nothing is decoded or played. Read-class.

Verify:
- Census the container before the event graph: bank inventory and wem tables here are the population census_akpk_event_graph's resolutions are checked against.

### Near-miss neighbours — when NOT to use this tool

- **`census_akpk_event_graph (this skill)`** — the event->sound graph over the same package (HIRC objects, actions, wem resolution). The container/chunk inventory is this tool.
- **`census_fsb5_container (games audio skill)`** — the FMOD bank census — the reader the refusal itself names for FSB5 bytes.
- **`inspect_godot_pck (games remainder, another lane)`** — the Godot PCK census — the reader the refusal names for GDPC bytes.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no Wwise AKPK fixture exists; the probed behaviour on FSB5 bytes is an unsupported_target refusal — "not a Wwise AKPK package: magic is \"FSB5\", not \"AKPK\"" (the message also routes GDPC bytes to inspect_godot_pck). No bank inventory is fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_akpk_container 4/4 PASS: CONTRACT-ONLY coverage — no AKPK package was censused: the graded contract is the probed unsupported_target AKPK-magic refusal (which names the correct reader for the supplied bytes), plus the missing-target, wrong-format, and malformed-args refusals. The header/bank/wem-table census happy path is unproven by this suite.

---
## `census_akpk_event_graph`

Census one Wwise AKPK package's event->sound graph (the HIRC object graph of every bank, BKHD version 135): every bank accounted parsed / unsupported_version / failed-with-reason, every Event with its Actions (class, scope, target, state/switch/bank parameters), playable targets expanded through containers to the wem file ids, sizes and locations (embedded / loose / external / not_in_container) they resolve to, cross-bank references named as external_refs, and STID bank-name tables. Graph only: no wem or HCA payload is decoded or extracted

- Provider: `wwise` · class: `read` ·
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
census_akpk_event_graph({
  "target": "<one Wwise AKPK package (.pck) under a target root>"
})
```

Suite call args (contract eval census_akpk_event_graph__contract-primary): {"target": "@ref:fsb5-pcm-bank/bank.fsb"} — an FSB5 bank, because no AKPK fixture exists; the graded behaviour is the magic refusal below.

### Output and verification

The package's event->sound graph: the HIRC object graph of every bank (BKHD version 135), every bank accounted parsed / unsupported_version / failed-with-reason, every Event with its Actions (class, scope, target, state/switch/bank parameters), playable targets expanded through containers to the wem file ids, sizes and locations (embedded / loose / external / not_in_container) they resolve to, cross-bank references named as external_refs, and STID bank-name tables. Graph only: no wem or HCA payload is decoded or extracted. Read-class.

Verify:
- Every bank must appear with one of the three dispositions (parsed / unsupported_version / failed-with-reason) — a bank missing from the graph is a census defect, not a silent skip.
- A wem resolved as not_in_container or named in external_refs is a stated fact about the package, not an extraction failure to retry.

### Near-miss neighbours — when NOT to use this tool

- **`census_akpk_container (this skill)`** — the container/chunk/wem-table inventory of the same package. The event graph is this tool.
- **`census_fsb5_container (games audio skill)`** — FMOD banks have no Wwise event graph; their census is that tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite: no Wwise AKPK fixture exists; the probed behaviour on FSB5 bytes is an unsupported_target refusal — "not a Wwise AKPK package: magic is \"FSB5\", not \"AKPK\"". No graph is fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_akpk_event_graph 4/4 PASS: CONTRACT-ONLY coverage — no event graph was censused: the graded contract is the probed unsupported_target AKPK-magic refusal, plus the missing-target, wrong-format, and malformed-args refusals. The HIRC event-graph happy path (BKHD v135) is unproven by this suite.

## Guardrails

- Preconditions: the Wwise AKPK package (.pck) is in hand as a file.
- Forbidden: resolving a wem reference to a bank the package does not name; treating a cross-bank reference as resolved inside this package.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the AKPK container census (header/table reconciliation, language table, per-bank chunk inventory, wem tables) and the event→sound graph census (HIRC objects, Event Actions, wem resolution, cross-bank references named as leaving the package).
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: header and tables reconcile mechanically; event→wem resolution is read from the HIRC graph, and unresolved references are named, not dropped.
- Failure output: the tool's refusal verbatim, naming the target it failed on
