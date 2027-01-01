---
name: ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-web-games
description: >-
  Census web-delivered games with fathom: the NW.js/Electron shell census (runtime family, manifest claims vs structure, payload family) and the web-tree census (classification, entry documents, script and style inventories). Nothing is executed or rendered. Covers 2 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_html5_shell`, `census_web_tree`. Use when an HTML5, NW.js, or Electron game tree must be censused — its shell and payload family identified, its manifest claims checked against structure, or its documents/scripts/styles inventoried. Trigger keywords: census_html5_shell, census_web_tree, HTML5 game, NW.js, Electron shell, package.json manifest, web export, payload family.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_html5_shell
    - census_web_tree
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom web games — HTML5 shell and web-tree censuses

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two censuses of the same trees at two altitudes. census_html5_shell decides what the delivery vehicle IS — shell family from runtime markers, package.json engine claims recorded as claims (contradictions are conflicts), payload family by structure alone (never guessed). census_web_tree censuses the documents themselves — classification fail-closed from markers and signatures, entry documents with references resolved, script inventory with hashes, style inventory. Both are static: no script runs, nothing renders, and an unidentified family is refused by name rather than assigned the nearest engine.

## The workflow — how the family composes

1. **`census_html5_shell` first** for identity: shell family from runtime name markers; the package.json manifest read as data — its engine claims are recorded as CLAIMS, and a claim the structure contradicts is reported as a conflict, never promoted. Payload family comes from structure alone (Tyrano, RPG Maker MZ/MV, Unity WebGL, Construct, Phaser, Twine, plain HTML5, or unidentified — refused by name).
2. **`census_web_tree`** for the document census: classification (hand-written / known engine export / unclassified, fail-closed), entry documents with script/stylesheet/media references resolved against the tree, the script inventory (size, SHA-256, referenced-or-not, function/string/template structure, ### headers and [marker] tokens counted in string content), and the style inventory with url() references.
3. **Security facts stay bounded**: RPG Maker encrypted-media counts and System.json encryption flags report key PRESENCE only — the key value is never emitted by either census, and no eval or record may ask for it.
4. **Static means static**: node_modules is counted as dependency code, not inventoried; nothing is executed, rendered, or played, so runtime behaviour claims never cite these censuses.

Cross-reference: the same tree's UI construction is `census_ui_tree` (animator & UI family); its engine fingerprint as a game tree is `census_game_tree` (games census skill).

## `census_html5_shell`

Census an NW.js / Electron shell or plain HTML5 game tree: the shell family from runtime name markers (NW.js, Electron, none, unresolved), the package.json manifest read as data with its engine claims recorded as claims (a claim the structure contradicts is reported as a conflict), the payload family by structure alone (Tyrano, RPG Maker MZ or MV, Unity WebGL, Construct, Phaser, Twine, plain HTML5, or unidentified — refused by name, never guessed), the script inventory (size, SHA-256, bundle shape, source-map presence; node_modules counted as dependency code, not inventoried), the asset census in census_game_tree's class taxonomy, RPG Maker encrypted-media counts and System.json encryption flags (key presence only, never its value), delegation to extract_rpgmaker_dialogue when an output directory is supplied with the media extraction legs named, and the licence/readme plus age-evidence surface for the study pipeline (locations only, no verdict). Nothing is executed or rendered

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
| `output_dir` | string | no | Output directory under a configured target root; when supplied for an RPG Maker payload, the delegated dialogue extraction writes its dump there |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_html5_shell({
  "target": "<NW.js / Electron shell or HTML5 game tree under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the html5-shell fixture censuses as the shell leg the suite grades (shell family, manifest claims, payload family, script inventory, asset census).

### Output and verification

An NW.js/Electron shell or plain HTML5 game tree: shell family from runtime name markers (NW.js, Electron, none, unresolved); package.json read as data with engine claims recorded as claims (a contradicted claim is a conflict); payload family by structure alone (Tyrano, RPG Maker MZ/MV, Unity WebGL, Construct, Phaser, Twine, plain HTML5, or unidentified — refused by name, never guessed); script inventory (size, SHA-256, bundle shape, source-map presence; node_modules counted as dependency code, not inventoried); asset census in census_game_tree's taxonomy; RPG Maker encrypted-media counts and System.json encryption flags (key presence only, never its value).

Verify:
- Keep claims and structure in separate columns: family from markers/structure, claims from the manifest, conflicts named.
- Reconcile the asset census against census_game_tree's taxonomy for the same tree before citing class counts.

### Near-miss neighbours — when NOT to use this tool

- **`census_web_tree`** — classification and inventories of a hand-written web tree. The shell census — runtime family, manifest claims, payload family — is this tool.
- **`census_ui_tree`** — the UI layer of the same families. Shell and payload identity are this tool.

### Failure modes

- A manifest engine claim the structure contradicts is reported as a conflict — the claim is never promoted to the payload family on the manifest's say-so.
- An unidentified payload family is refused by name, never guessed from a filename; the System.json encryption key's VALUE is never emitted, only its presence.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_html5_shell 4/4 PASS: the shell census on the html5-shell fixture, the not-a-directory refusal, and the missing/malformed legs.

---
## `census_web_tree`

Census a hand-written HTML/CSS/JavaScript game tree (or one HTML document): classification as hand-written, a known engine's web export (Phaser, RPG Maker, Construct, Tyrano, Unity WebGL, Twine, a WebAssembly runtime), or unclassified — fail-closed, from name markers and content signatures — plus the entry documents with their script, stylesheet and media references resolved against the tree, the script inventory (size, SHA-256, whether a document references it) with function, string and template-literal structure, ### section content-block headers and [marker] control tokens counted inside string content, and the style inventory with its url() references. Nothing is executed, rendered, or played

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
census_web_tree({
  "target": "<HTML/CSS/JS game tree or one HTML document under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the html5-shell fixture censuses as the web-tree leg the suite grades (classification, entry documents, script and style inventories).

### Output and verification

A hand-written HTML/CSS/JavaScript game tree (or one HTML document): classification as hand-written, a known engine's web export (Phaser, RPG Maker, Construct, Tyrano, Unity WebGL, Twine, a WebAssembly runtime), or unclassified — fail-closed, from name markers and content signatures; entry documents with script/stylesheet/media references resolved against the tree; script inventory (size, SHA-256, referenced-or-not) with function, string and template-literal structure; ### section headers and [marker] control tokens counted inside string content; style inventory with url() references. Nothing is executed, rendered, or played.

Verify:
- Check entry-document references resolve against the tree: an unresolved reference is a finding, not a footnote.
- Cite the classification with its markers/signatures — the name alone is not the evidence.

### Near-miss neighbours — when NOT to use this tool

- **`census_html5_shell`** — the shell census (runtime family, package.json claims, payload family). The document/script/style census of the tree itself is this tool.
- **`census_ui_tree`** — UI construction across engine families. A web tree's documents and inventories are this tool.

### Failure modes

- Classification is fail-closed: a tree matching no signature is unclassified — never assigned the nearest engine.
- Nothing is executed or rendered: behaviour claims about the game's runtime did not come from this census.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_web_tree 4/4 PASS: the web-tree census on the html5-shell fixture, the honest wrong-format answer, and the missing/malformed legs.

## Guardrails

- Preconditions: the web game tree is in hand as files; the census is static — nothing in the tree is executed or rendered.
- Forbidden: executing or rendering target content to settle a classification; reporting manifest claims as structure facts — claims are checked against structure, never copied from it.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the shell census (runtime family, manifest claims vs structure, payload family) and the web-tree census (classification, entry documents, script and style inventories).
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: manifest claims are reconciled against the tree's actual structure; inventories are deterministic over the same tree.
- Failure output: the tool's refusal verbatim, naming the target it failed on
