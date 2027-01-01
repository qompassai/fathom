# Ground truth — Mono/IL2CPP inspection family

- Fathom eval suite (fathom-evals/1.1), observe suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/observe.json`;
  results `evals/results/2026-12-19-0.9.9-observe.json`): 82 evals,
  82/82 PASS. Per tool: mono_attach 2/2, mono_enum 2/2,
  mono_instances 1/1, mono_resolve 2/2.
- Coverage honesty: all four tools are REFUSAL-CONTRACT-ONLY in
  this suite — the seat-only collector cannot be launched by the
  eval runner, so no live runtime exists in the sandbox. Proven:
  the access_denied refusal for a well-formed but unrecorded seat
  handle on all four tools, the bare-PID invalid_request refusal
  (mono_attach), the unknown-subject refusal listing the four valid
  census subjects (mono_enum, validation before the seat check),
  and the exactly-one-of field/method refusal (mono_resolve). NO
  live attach, census, instance, or resolution success is proven
  or claimed.
- All four tools are observe-class (live schema): default-deny
  without an allow_tools entry.
