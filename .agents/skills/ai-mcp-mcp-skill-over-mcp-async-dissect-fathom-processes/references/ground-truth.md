# Ground truth — process capture / dissect / patch family

- Fathom eval suite (fathom-evals/1.1), observe suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/observe.json`;
  results `evals/results/2026-12-19-0.9.9-observe.json`): 82 evals,
  82/82 PASS. Per tool: capture_process 3/3, dissect_compare 1/1,
  dissect_structure 2/2, patch_apply 2/2, patch_check 3/3.
- Coverage honesty: REFUSAL-CONTRACT-ONLY throughout. The seat tools
  prove the access_denied refusal for an unrecorded handle (a
  well-formed patch script parses cleanly first — the seat refusal,
  not a parse error, proves the shape) plus validation legs:
  bare-PID refusal, foreign script format, malformed PatchSite,
  zero-patch count bound. capture_process (execute-class) proves
  the allow_programs access_denied refusal, the empty-argv refusal
  (before the allowlist check), and the default-deny refusal; its
  happy path is unexercisable in the harness because the runner
  sandbox config has no allow_programs surface (finding OBS-F2) —
  a runner config extension is owed, not a fathom change.
- Class facts (live schema): capture_process and patch_apply are
  execute-class; the dissect pair and patch_check are observe-class.
  All are default-deny without allow_tools entries.
