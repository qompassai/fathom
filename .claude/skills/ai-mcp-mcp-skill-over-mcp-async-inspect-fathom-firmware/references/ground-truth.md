# Ground truth — firmware and EVM family

- Fathom eval suite (fathom-evals/1.1), observe suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/observe.json`;
  results `evals/results/2026-12-19-0.9.9-observe.json`): 82 evals,
  82/82 PASS. Per tool: extract_firmware_regions 3/3,
  inspect_evm_bytecode 8/8, inspect_firmware 3/3,
  list_firmware_regions 2/2.
- FULL positive coverage — the observe pack's fully exercised
  family. Proven positives: the zip-known fixture inspects as
  format 'zip' (625 B, signatures at 0/53/373, entropy 6.2789
  bits/byte, status partial), header-validates as one zip region
  (offset 0, 3-entry central directory), and extracts
  (files_written 1, bytes_written 625, refused 0); the zero-byte
  image's honest 'unknown' inspection and zero-region extraction;
  the plain-text file's zero-region list. EVM: the 226-byte
  dispatcher yields exactly two candidates (0x06fdde03 @33,
  0x095ea7b3 @44, both followed_by_eq), the creation stub's honest
  empty inference, and the file-input form.
- Findings carried: OBS-F3 — extract_firmware_regions'
  manifest_sha256 binds the absolute output path (identical
  extractions into two directories hashed 0de64199… vs
  00957906…); the suite normalizes the field and this skill
  teaches presence-only citation. Argument inference in EVM
  inspection is an unknown by design (SPEC 9.4 scaffold).
- Class facts (live schema): inspect_firmware,
  list_firmware_regions and inspect_evm_bytecode are read-class;
  extract_firmware_regions is observe-class.
