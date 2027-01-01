# Ground truth — ghidra types family

- Fathom eval suite (fathom-evals/1.1), ghidra suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/ghidra.json`;
  results `evals/results/2026-12-19-0.9.9-ghidra.json`): 135 PASS /
  1 FAIL — the FAIL is GHIDRA-F1, a deliberate contract FAIL on
  create_typedef over the archive builtin 'int', which is THIS
  family's central distinction: the read validators resolve archive
  builtins; the G2 mutation path resolves only the program's data
  type manager. Per tool: get_data_type_size 1/1, get_enum_values
  1/1, get_struct_layout 1/1, get_type_size 2/2 (incl. the
  bogus_type valid:false adversarial), get_valid_data_types 1/1,
  list_data_type_categories 1/1, list_data_types 1/1,
  search_data_types 1/1, validate_data_type 2/2 (incl. bogus_type),
  validate_data_type_exists 1/1.
- Fixture facts: 10 program types (byte/dword builtins + /ELF
  structures); 136 valid types (page 100, first AIFF-Sound);
  categories '/' (6 types, 1 subcategory) and '/ELF' (4);
  'Elf' search matches 4 of 10; 'int' exists/valid/size 4 as an
  archive builtin while absent from the program set; ProbeStruct
  (setup-created) lays out a:byte@0, b:dword@1, length 5;
  ProbeEnum (setup-created) holds ZERO=0, ONE=1, length 4.
