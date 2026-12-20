---
"fathom": patch
---

Evals fixture durability cure: the empty directories that are part of a fixture's shape (corpus-empty itself, cue-fixture's spool, renpy-tree's game/audio and game/images) are now declared in the MANIFEST entries' new empty_dirs field, since git cannot carry empty directories and a fresh checkout silently lost them (intake_declare__corpus-empty and census_game_tree__adv-empty-tree ERRORed; fixtures verify FAILed on corpus-empty). The runner materialises the declared dirs in the staged copy on every run, fixtures verify treats a declared empty-dir fixture as its empty-map digest when absent, and a new fixtures setup step materialises them in the checkout tree for direct consumers of references/files. No fixture bytes or hashes change.
