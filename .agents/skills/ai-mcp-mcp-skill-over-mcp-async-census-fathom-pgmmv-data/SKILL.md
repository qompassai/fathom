---
name: ai-mcp-mcp-skill-over-mcp-async-census-fathom-pgmmv-data
description: >-
  Census a decrypted Pixel Game Maker MV (PGMMV / AGTK) project.json into a
  systems record: scene/object/animation/tileset lists, the variable and
  switch tables with initial values (the game's measured tuning), the
  trilingual textList corpus, plugin identities, and the media census of the
  decrypted tree (PNG validity + dimensions, OGG probe durations). Use after
  the enc layer is opened (see the PGMMV decrypt skill) when a PGMMV title's
  mechanics, economy, quotas, or stage structure must be measured from its
  own data layer instead of its docs. Trigger keywords: PGMMV, AGTK,
  project.json census, variableList, switchList, textList, sceneList,
  measured tuning, decrypted tree census. Do not use for opening the enc
  layer itself (that is the PGMMV decrypt skill) or on a still-encrypted
  tree.
metadata:
  origin_lane: pixel-art-re-20261220 slave-farm-maker lane
  content_label: nsfw
  covers_tools:
    - "fathom census_pgmmv_project"
    - "python3 + PIL + ffprobe (seat census instruments)"
  generated_from: Slave Farm Maker full-RE lane 2026-12-20 (project.json v1.0.6, 1,286 enc files opened)
allowed-tools: Read Bash
compatibility: >-
  Requires a decrypted PGMMV/AGTK tree (the enc layer already opened) and either the fathom MCP server on primo or the seat census instruments (python3 + PIL + ffprobe) on the machine holding the tree.
---

# PGMMV project-data census — measure the game from its decrypted data layer

> A PGMMV title's docs (HELP.txt, READ ME) describe the shell; the systems
> live in `project.json`. Before the enc layer opened, Slave Farm Maker's
> record could only measure save slots, an fps patch, and filename classes —
> the farm economy, the puzzle quotas, and the stage structure were all
> NOT-EXTRACTED. One census of the decrypted project.json replaced every
> one of those gaps with measured values. Do the census before writing any
> mechanism table or clean-room build.

## Workflow

1. **Open the layer first** with the PGMMV decrypt skill
   (`ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-pgmmv`). Census only
   the decrypted tree in the seat; never the original.
2. **Parse project.json in full** and record, with counts:
   - `sceneList` names (the game's actual screens/stages),
   - `objectList`, `animationList`, `tilesetList`, `imageList` sizes,
   - `pluginList` — resolve each entry to its decrypted plugin file and
     record the plugin's own stated purpose (its source header), not a
     guess from the filename,
   - `bgmList` / `seList` / `voiceList` registrations (voiceList names the
     character classes).
3. **Extract the variable + switch tables with initial values.**
   `variableList` initials are the game's shipped tuning: starting money,
   quotas, timers, HP, XP thresholds, placed-unit counters. Record them
   verbatim (name + initial value) — they are the difference between a
   measured build and a placeholder build. `switchList` names map the
   game's state machine (save/load/copy/delete flows, stage states).
4. **Screen the text corpus on evidence.** `textList` entries carry
   per-locale text (ja_JP / en_US / zh_CN in the titles of record). Sweep
   the full string set for age/status markers and resolve every hit in
   context before reporting: font `letterLayout` glyph tables produce
   歳/才 hits that are character-set data, not statements. A hit count
   without its context is not a screen result.
5. **Census the decrypted media**: every PNG opens and verifies (record
   the dimension census — sprite-bank cell sizes live there); every OGG
   probes with ffprobe (record per-class counts and total duration).
   Encrypted-tree audio census returning "unknown" is expected behaviour
   on sealed input, never a measurement.
6. **Reconcile**: decrypted-file count + plaintext carry-over = the
   holding's file census, exactly. Saves (`Resources/save/play_*.json`)
   parse as JSON with the engine's save keys. Any mismatch is named,
   not rounded.

## Failure modes

- **Building from docs alone**: HELP.txt thresholds (100/150 placed
  units) were real but were the *only* numbers the sealed record had;
  the economy and puzzle numbers were all in the data layer.
- **Reporting glyph-table hits as content**: see step 4.
- **Assuming one build's coverage**: enc coverage and even the game's
  genre mix vary per build; census the holding in hand.
- **Estimating durations/sizes for sealed media**: counts and sizes
  only, until the layer opens.

## Proof

- Slave Farm Maker (2026-12-20): project.json v1.0.6 — 12 scenes,
  6 object roots, 14 animation sets, 4 tilesets, 96 variables /
  57 switches with initials (G = 10,000,000; gem quota 100; stone 16;
  slime 50; gold 16; time 60; enemy HP 100; XP need 1,000), 257 texts
  × 3 locales, 3 plugins identified from source (coordinate getter,
  minimap, SE volume). Media: 626/626 PNG verified, 651/651 OGG probed
  (5,614.421 s total). (The 2026-12-20 census seat's instruments and
  outputs are no longer on primo — citation removed at the 2026-12-29
  grill; the measured values stand on the closure record.) Closure at hatch
  `~/workspace/pixel-art-re-20261220/slave-farm-maker/CLOSURE.md`.

## Guardrails

- **Preconditions:** the enc layer is opened and the decrypted tree is in hand; the census runs on the decrypted `project.json`, never on enc-framed input.
- **Forbidden:** recording a document's stated values (HELP.txt, READ ME) as measured tuning; reporting a sweep hit count as a screen result without resolving every hit in context; recording codec/duration estimates for media that was not probed.
- **Stop conditions:** `project.json` does not parse, or a system table is absent from the data layer — stop and record that system NOT-EXTRACTED with the reason; do not fill it from docs.
- **Owner escalation:** an age-marker or §3-relevant hit that context does not resolve is the Owner's determination, never the lane's.

## Outputs

- **Artefacts:** the systems record for the title — scene/object/animation/tileset lists, the variable and switch tables with initial values, the textList corpus, plugin identities, and the media census (PNG validity + dimensions, OGG probe durations).
- **Homes:** the title's record/closure home of record for the lane that commissioned the census; the census values are cited from there, not restated from memory.
- **Formats:** measured tables and counts in the record's Markdown; machine-consumed counts as JSON where the consuming lane requires them.
- **Verification:** counts reconcile against the decrypted tree (file census, parse of the full `project.json`); every value is traceable to the data layer.
- **Failure output:** a per-system NOT-EXTRACTED line naming the missing table or the failed parse — never a silent gap and never a doc-derived substitute.
