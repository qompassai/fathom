# Ground truth — Android operation family

- Fathom eval suite (fathom-evals/1.1), observe suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/observe.json`;
  results `evals/results/2026-12-19-0.9.9-observe.json`): 82 evals,
  82/82 PASS. Per tool: census_android_device 2/2,
  force_stop_android_app 1/1, inspect_android_apk 4/4,
  install_android_apk 2/2, launch_android_activity 1/1,
  observe_browser 5/5, pull_android_apk 1/1, read_android_logcat 2/2.
- FULL positive coverage: inspect_android_apk (the zip-known
  fixture inventories exactly — 625 B, 3 entries, no dex/arsc/
  native libs, manifest honestly unknown, status partial; plus
  empty / non-ZIP / missing-file refusals) and observe_browser
  (example.com: title 'Example Domain', exit_code 0, no forms, not
  truncated; plus scheme / empty / whitespace / unreachable
  refusals). observe_browser's positive is network-dependent and
  asserts only stable fields — dom_sha256 is NOT asserted
  (finding OBS-F1, page-content volatility).
- REFUSAL-CONTRACT-ONLY: the six device tools. No Android device
  was attached in the eval environment (verified: primo
  `adb devices` empty, 2026-12-19); proven is the fail-closed
  target_unavailable refusal (incl. the by-name unattached-serial
  refusal and install's validate-path-before-device ordering). No
  on-device behaviour is proven or claimed.
- Class facts (live schema): force_stop / install / launch are
  execute-class (policy-gated); inspect_android_apk is read-class;
  the rest are observe-class.
