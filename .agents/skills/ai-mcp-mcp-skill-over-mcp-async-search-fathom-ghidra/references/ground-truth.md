# Ground truth — ghidra search family

- Fathom eval suite (fathom-evals/1.1), ghidra suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/ghidra.json`;
  results `evals/results/2026-12-19-0.9.9-ghidra.json`): 135 PASS /
  1 FAIL (GHIDRA-F1 on create_typedef, not this family).
  Per tool: detect_crypto_constants 1/1, detect_malware_behaviors
  1/1, disassemble_bytes 2/2 (incl. the length-8192 invalid_request
  adversarial), extract_iocs_with_context 1/1,
  find_anti_analysis_techniques 1/1, get_property 1/1,
  list_properties 1/1, list_property_maps 1/1, list_scripts 1/1,
  list_strings 1/1, search_byte_patterns 2/2 (incl. the malformed
  'zz' invalid_request adversarial), search_instructions 1/1,
  search_inventory 1/1.
- Fixture facts: pattern '55 48 89 e5' matches once at 00401000 in
  segment_0 inside entry; 'RET' matches once at 0040100a; the
  11-byte entry body disassembles to 5 instructions, consumed 11,
  listing_agreement 5; strings both findings total 0; crypto scan
  examined = total = 13, zero findings; IOC extraction zero over
  zero strings; both detectors partial with their named unknowns
  (static_code; instruction_set); property maps/properties empty;
  get_property on the absent 'Bookmarks' map answers partial with
  a property_map unknown; list_scripts is the pack's
  discoverability evidence (5 provider scripts with digests,
  FathomExportAnalysis.java bb6b21b6… run_by_fathom).
