# Ground truth — ghidra names family

- Fathom eval suite (fathom-evals/1.1), ghidra suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/ghidra.json`;
  results `evals/results/2026-12-19-0.9.9-ghidra.json`): 135 PASS /
  1 FAIL (GHIDRA-F1 on create_typedef, not this family).
  Per tool: get_external_location 1/1, list_calling_conventions 1/1,
  list_class_members 1/1, list_classes 1/1,
  list_external_locations 1/1, list_names 1/1, list_namespaces 1/1.
- Fixture facts (native proof-subject-binary ELF): 2 stored symbols
  (DEFAULT-source label Elf64_Phdr_ARRAY_00400040 + IMPORTED
  function symbol entry); namespaces empty (total 0); classes
  empty (total 0); external locations empty (total 0); lookup of
  'entry' as an external matches nothing with the query echoed;
  list_class_members for the absent class 'Global' answers partial
  with a class unknown; 5 calling conventions for x86:LE:64
  (__stdcall default, MSABI, syscall, processEntry, __thiscall).
