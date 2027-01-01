# Ground truth — intake family

- Census refresh, 2026-12-21 (supersedes the 0.9.9 basis
  below as the statement of the live surface; the
  2026-12-19 probes stand as their dated record): the
  deployed fathom on primo is the 2026-12-21 build
  (deploy commit `ac08c722`, per the fathom deploy record
  of the same date). Probed firsthand on primo in this
  act: `/opt/fathom/bin/fathom` sha256
  `64e834b46da4d24bcaf8eecd849a294bff141ea269ccffe2dc2b0a6c137efc29`;
  `fathom --version` prints `fathom 0.9.15` — the crate
  version string was NOT bumped by the deploy, and no
  0.9.16 exists; `fathom doctor` reports version 0.9.15,
  337 tools total / 336 available / 1 not_implemented;
  `fathom card` lists all five intake tools
  (`intake_preflight`, `intake_declare`, `intake_screen`,
  `intake_verify_declaration`, `intake_cue_translation`)
  on the deployed surface.
- Live probes, 2026-12-19 (fathom 0.9.9, primo): `sources/core-probes.md`
  in the fathom-skill-layer record — declare produced a real
  corpus-declaration/1 (2 items, sha256s recorded); verify of a fresh
  declaration items_ok 2; screen of the fixture returned SCREEN_HELD
  for both items with stat_card items_in 2 / held 2 / bytes_extracted 0
  because intake_preflight refuses on this box (SANDBOX_PREFLIGHT_REFUSAL,
  check=closure — the offline nix closure does not realise); cue refused
  CUE_MANIFEST_UNREADABLE (no extraction manifest at the configured path).
- Fathom eval suite (fathom-evals/1.1): the stateful core suite
  (43 evals incl. all five intake tools) is authored at
  `authored/core-stateful.json` in the fathom-evals record — AUTHORED,
  NOT RUN as of 2026-12-19; verdicts there are predicted, and this
  skill's probe record above is the run evidence until the suite runs.
- Estate law: model intake gate (MEMORY.md) — FAIL/SUSPICIOUS
  quarantines by move, never deletes; nothing screened that was not
  declared.
