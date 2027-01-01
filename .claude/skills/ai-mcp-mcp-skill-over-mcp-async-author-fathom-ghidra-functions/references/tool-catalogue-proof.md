# Fathom ghidra authoring — eval proof and fixture

Detail for `tool-catalogue.md`: where the catalogue's claims were proven, and
the fixture its worked examples run against. Open this when a claim needs its
evidence, or before re-deriving the catalogue against a newer server. For
calling the tools, the catalogue itself is enough.

## Suite of record

- Fathom eval suite `ghidra.json` (fathom-evals/1.1), RUN 2026-12-19 against
  fathom 0.9.9: **135 PASS / 1 FAIL**, the one failure being GHIDRA-F1
  (mutation-path type resolution; see the catalogue).
- Primo mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`;
  results `evals/results/2026-12-19-0.9.9-ghidra.json`.

## Fixture

Every worked example targets `@ref:proof-subject-binary/subject.elf`, the
suite's proof-subject-binary fixture: a hand-crafted minimal ELF64 with entry
at `00401000`. Facts that read as fixture trivia in the catalogue — entry has
no parameters or locals on a fresh import, every executable initialized byte
is covered by entry's body, `00400100` lies inside a segment but outside
entry's body, `00401020` is past the block end — are properties of this
fixture, proven there, not promises about an arbitrary program.

Setup the suite performs before some calls, which the examples assume:
`delete_function` first creates `probe_fn` at `00400100`;
`rename_variable`, `set_decompiler_variable_type`, `set_local_variable_type`,
and `set_parameter_type` first set entry's prototype to `byte entry(byte x)`
so parameter `x` exists.

## Per-tool proof (2026-12-19, fathom 0.9.9)

- `create_function` 1/1 PASS: a function created at an in-block address
  commits with `function_created@400100=probe_fn`.
- `create_function_signature` 1/1 PASS: a signature data type created from a
  program-type prototype commits with `signature=ProbeSig`.
- `delete_function` 1/1 PASS: a setup-created function deleted by address
  commits with `function!=deleted:400100`.
- `find_next_undefined_function` 1/1 PASS: the fully-covered fixture honestly
  reports found false with 0 padding-only gaps skipped.
- `rename_function` 2/2 PASS: the rename commits
  (`function@401000=renamed_entry`) AND the ungranted call is refused
  `access_denied` with nothing applied — the verbatim proof of the
  default-deny class rule the other execute tools inherit.
- `rename_function_by_address` 1/1 PASS: the by-address form commits the same
  rename with the same postcondition.
- `rename_global_variable` 1/1 PASS: the global symbol rename commits with
  `symbol@401000=renamed_global`.
- `rename_variable` 1/1 PASS: a prototype-created parameter renamed via the
  entry-address form commits with `variable@401000=renamed_var`.
- `set_decompiler_variable_type` 1/1 PASS: the decompiler variable typed byte
  commits with `variable_type@401000=byte`.
- `set_function_no_return` 1/1 PASS: marking entry no-return commits with
  `no_return@401000`.
- `set_function_prototype` 1/1 PASS: a program-type prototype set on entry
  commits verbatim (`prototype@401000=byte entry(byte x)`).
- `set_local_variable_type` 1/1 PASS: the variable typed byte commits with
  `variable_type@401000=byte`.
- `set_parameter_type` 1/1 PASS: parameter index 0 typed byte commits with
  `parameter@401000[0]=byte`.
- `validate_function_prototype` 1/1 PASS: `int f(int x)` validates clean —
  valid true, zero problems, both parts resolving to the builtin `int`. This
  is the read-side half of GHIDRA-F1: the same `int` rolls back on the
  mutation path.

Two failure facts were proven verbatim on tools outside this cluster and
applied here as class rules: the address grammar refusal (`invalid_request`
for `create_label` with `zzzz`) and, on the read side, `target_unavailable`
for a target that does not exist under the configured roots.
