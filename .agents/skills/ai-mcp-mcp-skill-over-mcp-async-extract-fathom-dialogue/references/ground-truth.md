# Ground truth — dialogue family

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408/408
  PASS. Per tool: census_dialogue_tree 4/4 (Ren'Py fixture: status
  partial, dialogue finding, totals labels 1 / rpyc_files 1, first
  file renpy_source; the wrong-format leg answers honestly-empty,
  status partial with zero coverage), extract_rpgmaker_dialogue 4/4
  (messages 1, text_lines 2, maps_with_dialogue 1, files 2, dump
  sha256 recorded), reconstruct_rpgmaker_story_graph 4/4
  (map_events 1 / pages 1, transfer_edges 0, dump sha256 recorded).
- No contract-only tools in this family: every tool's positive leg
  ran against a real fixture.
