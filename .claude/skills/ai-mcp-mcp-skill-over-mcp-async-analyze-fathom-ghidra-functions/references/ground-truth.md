# Ground truth — ghidra functions family

- Fathom eval suite (fathom-evals/1.1), ghidra suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/ghidra.json`;
  results `evals/results/2026-12-19-0.9.9-ghidra.json`): 135 PASS /
  1 FAIL (GHIDRA-F1 on create_typedef, not this family).
  Per tool: analyze_function 1/1, diff_functions 1/1,
  find_similar_functions 1/1, get_bulk_function_hashes 1/1,
  get_bulk_xrefs 1/1, get_entry_points 1/1, get_function_call_graph
  1/1, get_function_hash 2/2 (incl. the unknown-function
  invalid_request adversarial), get_function_jump_targets 1/1,
  get_function_labels 1/1, get_function_pcode 1/1,
  get_function_signature 1/1, get_function_variables 1/1,
  get_function_xrefs 1/1, get_full_call_graph 1/1,
  list_functions 2/2 (incl. the limit-0 invalid_request adversarial).
- Fixture facts (proof-subject-binary ELF): the sole function is
  entry at 00401000, body_size 11, 5 instructions; its SHA-256 over
  instruction bytes is e9d7d898…, identical across get_function_hash,
  get_bulk_function_hashes, and the documentation tools; references
  to entry are 2 (EXTERNAL entry-point + DATA from 00400018);
  references from are 0; the full call graph is partial with an
  indirect_calls unknown.
