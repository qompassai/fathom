---
name: ai-mcp-mcp-skill-over-mcp-async-extract-fathom-dialogue
description: >-
  Work a game's dialogue and story layer with fathom's dialogue family: the read-only multi-engine dialogue census (Ren'Py, Tyrano, Naninovel, Yarn/Ink), the MV/MZ dialogue.jsonl extraction (Show Text + choices, speakers resolved), and the MV/MZ story-graph reconstruction (transfer, call, and branch edges with defects as diagnostics). Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_dialogue_tree`, `extract_rpgmaker_dialogue`, `reconstruct_rpgmaker_story_graph`. Use when a game tree's dialogue/story layer must be censused across engines, an MV/MZ title's dialogue must be dumped with speakers and counts for translation or review, or its story graph must be reconstructed from the event programs. Trigger keywords: census_dialogue_tree, extract_rpgmaker_dialogue, reconstruct_rpgmaker_story_graph, dialogue census, dialogue.jsonl, story graph, Ren'Py dialogue, Show Text, transfer edges.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_dialogue_tree
    - extract_rpgmaker_dialogue
    - reconstruct_rpgmaker_story_graph
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom dialogue — multi-engine dialogue census, MV/MZ dialogue extraction, story-graph reconstruction

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Census, text, and structure are three different artefacts and this family keeps them apart. The census reads the story layer of any supported engine as data and names its gaps (compiled .rpyc is read at strings level, its structure named as a gap — never dressed as decompilation). The MV/MZ pair then splits the two things an RPG Maker title carries: the dialogue dump takes the words (messages with speakers, choice sets) and explicitly does NOT reconstruct the graph, while the story-graph verb takes the structure (transfers, common-event calls, branches) and flags structural defects as diagnostics rather than dropping them. Reading one artefact as if it were the other is the family's core near-miss.

## The workflow — how the family composes

1. **`census_dialogue_tree` first** over the game tree: labels, menus, choices, say lines and the jump/call graph for Ren'Py sources; labels/tags/jump graph for Tyrano .ks; census-level readings for Naninovel/Yarn/Ink; .rpyc at strings level with its structure named as a gap. Status partial with named gaps is the honest contract — carry it.
2. **Compressed-only MV/MZ titles route through the sibling extraction skill first** (`extract_rpgmaker_mv_data` restores the plain data/*.json tree); both verbs below read plain data.
3. **`extract_rpgmaker_dialogue`** for the words: dialogue.jsonl (map/event/page, speaker from the MZ name box or face name, text) from Show Text 101/401 plus choice sets 102, verified against the finding's counts and dump hash. This artefact names the story graph; it is not one.
4. **`reconstruct_rpgmaker_story_graph`** for the structure: story-graph.json with transfer edges (201 + script reserveTransfer), common-event call edges (117), and per-page branch structure (102 arms, 111 conditionals, 118/119 labels/jumps) — defects flagged as diagnostics, never dropped.

Routing: a cross-engine inventory question stops at step 1; a translation/review deliverable is step 3; a flow/branching question is step 4. The full typed event programs behind both MV/MZ verbs live in the sibling RPG Maker extraction skill (`extract_rpgmaker_mv_event_graphs`).

## `census_dialogue_tree`

Census the dialogue/story layer of a game tree as data: Ren'Py .rpy sources (labels, menus, choice options, say lines, jump/call story graph), compiled .rpyc at strings level (structure named as a gap), Tyrano .ks scenarios (labels, tags, jump graph), Naninovel .nani and Yarn/Ink containers at census level

- Provider: `dialogue` · class: `observe` ·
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
census_dialogue_tree({
  "target": "<a game tree under a target root>"
})
```

Suite call args (census_dialogue_tree__primary): {"target": "@ref:renpy-tree"}. On the fixture: status partial, one dialogue finding, totals labels 1 / rpyc_files 1, first file kind renpy_source.

### Output and verification

The dialogue/story layer of a game tree, censused as data: Ren'Py .rpy sources (labels, menus, choice options, say lines, the jump/call story graph), compiled .rpyc at strings level (its structure named as a gap), Tyrano .ks scenarios (labels, tags, jump graph), and Naninovel .nani / Yarn / Ink containers at census level. Finding kind dialogue. Observe-class: default-deny until allowlist-named.

Verify:
- Carry the status honestly: partial with the .rpyc structure named as a gap is the contract — never present a strings-level .rpyc reading as a decompilation.
- Use detail: summary / paging on large trees rather than re-running for a smaller answer.

### Near-miss neighbours — when NOT to use this tool

- **`extract_rpgmaker_dialogue (this skill)`** — the MV/MZ dialogue.jsonl EXTRACTION (files written). A read-only multi-engine dialogue census is this tool.
- **`reconstruct_rpgmaker_story_graph (this skill)`** — reconstructs the MV/MZ story graph as a written document. The census names story structure across engines without writing it.
- **`decompile_rpyc (games remainder, another lane)`** — actual .rpyc decompilation. This census reads .rpyc at strings level only and says so.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- Handed a foreign file it answers HONESTLY instead of refusing: status partial, coverage examined 0 / total 0, the mismatch recorded in findings — an empty honest census, never invented dialogue facts.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_dialogue_tree 4/4 PASS: the Ren'Py-tree dialogue census (status partial, dialogue finding with labels 1 / rpyc_files 1 and per-file kinds), the honest-empty wrong-format answer, plus the missing-target and malformed-args refusals.

---
## `extract_rpgmaker_dialogue`

Extract RPG Maker MV/MZ event dialogue from data/*.json (Show Text 101/401 messages with speaker — MZ name box or face name — and choice sets 102) into a dialogue.jsonl dump (map/event/page, speaker, text) in an output directory, with counts. The story graph is named, not reconstructed: transfer/branch logic is program, not data

- Provider: `dialogue` · class: `observe` ·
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
extract_rpgmaker_dialogue({
  "target": "<an MV/MZ game tree with plain data/*.json under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (extract_rpgmaker_dialogue__mv-tree): {"target": "@ref:rpgmaker-mv", "output_dir": "@work:out"}. On the fixture: status partial, one dialogue finding, messages 1, text_lines 2, maps_with_dialogue 1, files 2, dump_sha256 recorded.

### Output and verification

A dialogue.jsonl dump in the output directory — one row per message with map/event/page, speaker (MZ name box or face name), and text — extracted from data/*.json Show Text (101/401) commands, plus choice sets (102), with counts. The story graph is named, not reconstructed: transfer/branch logic is program, not data. Observe-class: default-deny until allowlist-named.

Verify:
- Verify the dump against the finding's counts (messages, text_lines, maps_with_dialogue) and its dump_sha256 — the counts are the extraction's claim.
- Do not present dialogue.jsonl as a story reconstruction: branching and transfers are explicitly out of this artefact.

### Near-miss neighbours — when NOT to use this tool

- **`reconstruct_rpgmaker_story_graph (this skill)`** — reconstructs exactly what this tool names and skips: transfer edges, common-event calls, branch structure, in story-graph.json.
- **`extract_rpgmaker_mv_event_graphs (sibling RPG Maker extraction skill)`** — the full typed event programs (all command classes). Dialogue text + choices only is this tool.
- **`census_dialogue_tree (this skill)`** — the multi-engine read-only dialogue census. An MV/MZ dialogue dump written to disk is this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). extract_rpgmaker_dialogue 4/4 PASS: the MV-tree dialogue extraction on the rpgmaker-mv fixture (messages 1, text_lines 2, maps_with_dialogue 1, dump hash recorded), plus the missing-target, wrong-format, and malformed-args refusals.

---
## `reconstruct_rpgmaker_story_graph`

Reconstruct the RPG Maker MV/MZ story graph from data/*.json event programs: transfer edges (201 direct designations and script reserveTransfer calls), common-event call edges (117), and per-page branch structure (102 choice arms, 111 conditional branches, 118/119 labels and jumps) in a story-graph.json document, with structural defects flagged as diagnostics rather than dropped

- Provider: `dialogue` · class: `observe` ·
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
reconstruct_rpgmaker_story_graph({
  "target": "<an MV/MZ game tree with plain data/*.json under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (reconstruct_rpgmaker_story_graph__mv-tree): {"target": "@ref:rpgmaker-mv", "output_dir": "@work:out"}. On the fixture: status partial, one story_graph finding, counts map_events 1 / pages 1, transfer_edges 0, dump_sha256 recorded.

### Output and verification

A story-graph.json document in the output directory: transfer edges (201 direct designations and script reserveTransfer calls), common-event call edges (117), and per-page branch structure (102 choice arms, 111 conditional branches, 118/119 labels and jumps), with structural defects flagged as diagnostics rather than dropped. Observe-class: default-deny until allowlist-named.

Landed shape (the Dec-5 fill, EB-9; in fathom main, `dialogue.rs`): the document's format id is `fathom-rpgmaker-story-graph/1`. The page walk reconstructs block structure from the command list's `indent` field plus the block codes — choice arms (102/402/403/404), conditional then/else spans (111/411/412), and loops (112/413) alongside the labels and jumps. A transfer by variable designation (201 with designation 1) names its target at runtime, so it is counted in the page's variable-transfer total, never drawn as an edge. Diagnostics carry kind, command index, and source for each defect (arm without its opener, jump to an undefined label, transfer to an unknown map, unclosed block, malformed command row). Map and common-event name tables validate edge targets when the title carries them; a missing table skips that validation, never the extraction.

Verify:
- Read the diagnostics as part of the result: a defect flagged is a fact about the game's programs, not a tool failure to retry away.
- Zero transfer edges on a one-map fixture is a measured count, not missing output — check counts before concluding the graph is empty by accident.

### Near-miss neighbours — when NOT to use this tool

- **`extract_rpgmaker_dialogue (this skill)`** — the dialogue text dump; it explicitly does NOT reconstruct this graph.
- **`extract_rpgmaker_mv_event_graphs (sibling RPG Maker extraction skill)`** — per-event typed command graphs. The cross-map transfer/call/branch graph is this tool.
- **`census_dialogue_tree (this skill)`** — census-level story naming across engines. A reconstructed MV/MZ graph document is this tool.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). reconstruct_rpgmaker_story_graph 4/4 PASS: the MV-tree story-graph reconstruction on the rpgmaker-mv fixture (story_graph finding, map_events 1 / pages 1, transfer_edges 0 as the measured count, defects as diagnostics), plus the missing-target, wrong-format, and malformed-args refusals.

## Guardrails

- Preconditions: the game tree is in hand and census_dialogue_tree has run first over it; compressed-only MV/MZ titles have been routed through the sibling extraction skill (extract_rpgmaker_mv_data) so both MV/MZ verbs read the plain data/*.json tree.
- Forbidden: reading one artefact as the other — the dialogue dump is the words and is NOT the story graph; the story-graph verb is the structure and does not carry the words; dressing compiled .rpyc structure up as decompilation (it is read at strings level, its structure named as a gap); dropping a structural defect the story-graph verb flags (defects are diagnostics, never dropped).
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the dialogue artefacts, kept apart by kind: the dialogue census (labels, menus, choices, say lines, jump/call graph, with gaps named), dialogue.jsonl (map/event/page, speaker, text, choice sets), and story-graph.json (transfer and common-event edges, per-page branch structure, defect diagnostics).
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: dialogue.jsonl verifies against the census finding's counts and dump hash; the story graph's edges trace to the typed event programs in the sibling extraction skill.
- Failure output: the tool's refusal verbatim, naming the target it failed on
