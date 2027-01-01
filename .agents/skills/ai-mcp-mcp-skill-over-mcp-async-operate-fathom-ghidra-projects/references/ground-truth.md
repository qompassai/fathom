# Ground truth — ghidra projects family

- Fathom eval suite (fathom-evals/1.1), ghidra suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/ghidra.json`,
  branch `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-ghidra.json`): 136 evals, 135 PASS,
  1 FAIL — the FAIL is GHIDRA-F1, a deliberate contract FAIL on
  create_typedef (an authoring-side tool, not in this family).
  Per tool: analysis_status 1/1, binary_overview 3/3 (incl. the
  missing-target target_unavailable and unimportable-stub
  execution_failure adversarial evals), get_program_options 1/1,
  get_project_info 1/1, list_analyzers 1/1, list_open_programs 1/1
  (availability CONTRACT — the capability_unavailable /
  not_implemented refusal, SPEC §4), list_option_groups 1/1,
  list_project_files 1/1, list_projects 1/1, project_info 1/1.
- All evals target the proof-subject-binary fixture (hand-crafted
  minimal ELF64, entry at 00401000, 4107 bytes, sha256 3c49379a…):
  program subject.elf, x86:LE:64:default, base 00400000, gcc;
  segment_0 spans the whole file; inventory 1 function / 2 symbols /
  0 strings; analysis 27 of 30 analyzers enabled; 170 program
  options in 5 groups (Analyzers 147).
