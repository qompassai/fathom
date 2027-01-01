# Ground truth — memory scans family

- Fathom eval suite (fathom-evals/1.1), observe suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/observe.json`,
  branch `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-observe.json`): 82 evals, 82/82
  PASS. Per tool: scan_aob 2/2, scan_new 4/4, scan_next 2/2,
  scan_results 2/2, session_table 5/5.
- Coverage honesty: all five tools are REFUSAL-CONTRACT-ONLY in this
  suite. The seat tools (scan_aob, scan_new, session_table write)
  prove the fail-closed access_denied refusal for a well-formed but
  unrecorded seat handle plus the argument-validation legs that fire
  before the seat check (bad AOB pattern, bare PID, bad value_type,
  between-without-range, bad session_table op, write-without-target,
  malformed-table integrity refusal). The artefact-id tools
  (scan_next, scan_results) prove the no-artefact invalid_request
  refusal and the scan-<16 hex> shape refusal. No live seat target
  exists in the eval sandbox (handles are issued by the external seat
  harness), so NO live scan success is proven or claimed.
- All five tools are observe-class (live schema): default-deny
  without an allow_tools entry; the class check precedes argument
  validation.
