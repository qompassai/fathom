# Ground truth — pointer scans and watchpoints family

- Fathom eval suite (fathom-evals/1.1), observe suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/observe.json`;
  results `evals/results/2026-12-19-0.9.9-observe.json`): 82 evals,
  82/82 PASS. Per tool: pointer_rescan 3/3, pointer_scan 2/2,
  pointermap_snapshot 1/1, watch_clear 2/2, watch_hits 2/2,
  watch_set 4/4.
- Coverage honesty: all six tools are REFUSAL-CONTRACT-ONLY in this
  suite. The seat tools (pointermap_snapshot, watch_set,
  pointer_rescan's live-seat form) prove the access_denied refusal
  for an unrecorded handle; the artefact-id tools (pointer_scan,
  pointer_rescan's map form, watch_hits, watch_clear) prove the
  no-artefact invalid_request refusal. Validation legs proven:
  malformed chain shape (before the artefact check), ptrmap-<16 hex>
  and watch-<16 hex> id shapes (the pmap- prefix is malformed),
  watch alignment / size / kind rules (before the seat check). No
  pointermap, chain, or watch artefact can be created in the eval
  sandbox, so NO live success is proven or claimed.
- All six tools are observe-class (live schema): default-deny
  without an allow_tools entry.
