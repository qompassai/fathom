# Fathom ghidra annotation — eval proof and suite fixtures

Detail for `tool-catalogue.md`: where its contract claims were proven, and the
exact suite calls behind the postcondition strings quoted there. Open this
when auditing a claim or reproducing a suite case; the catalogue itself is
the operating contract.

## Provenance

- Proof run: fathom eval suite `ghidra.json` (fathom-evals/1.1), RUN
  2026-12-19 against fathom 0.9.9 — 135 PASS / 1 FAIL (GHIDRA-F1). Primo
  mirror `evals/suites/ghidra.json`, branch `pax/fathom-evals-20261219`;
  results `evals/results/2026-12-19-0.9.9-ghidra.json`.
- Fixture target for every call below: `@ref:proof-subject-binary/subject.elf`,
  the suite's proof-subject-binary fixture — a hand-crafted minimal ELF64,
  entry at `00401000`. Postconditions render that address as `401000`.
- Every tool below passed 1/1 except `create_label` (2/2: creation plus the
  malformed-address refusal). Setup-seeded state (a `probe_label`, a
  probe-category bookmark, a seeded EOL comment) is created by the suite
  before the delete/rename/clear cases that consume it.

## Suite calls and proven outcomes

All calls also carried the fixture `target` above.

| Tool | Suite arguments (beyond `target`) | Proven outcome |
|---|---|---|
| `batch_create_labels` | `labels=[{address:"00401000", name:"batch_label"}]` | Single-label batch commits in one transaction; postcondition `label@401000=batch_label` |
| `batch_delete_labels` | `labels=[{address:"00401000", name:"probe_label"}]` | Setup label deleted via batch form commits; `label@401000!=deleted` |
| `batch_set_comments` | `comments=[{address:"00401000", text:"batch comment", type:"eol"}]` | Single EOL comment via batch form commits; `comment@401000:eol` |
| `clear_function_comments` | `address:"00401000"` | Clearing a seeded function body commits; `comments_cleared@401000` |
| `create_label` | `address:"00401000", name:"probe_label"`; adversarial leg `address:"zzzz"` | Creation commits (`label@401000=probe_label`) and malformed address refused `invalid_request`, nothing created |
| `delete_bookmark` | `address:"00401000", category:"probe"` | Setup bookmark deleted by address+category commits; `bookmark@401000!=deleted` |
| `delete_label` | `address:"00401000", name:"probe_label"` | Setup label deleted commits; `label@401000!=deleted` |
| `get_comment` | `address:"00401000"` | Fresh program returns empty comments list — recorded absence, not an error |
| `get_plate_comment` | `address:"00401000"` | Fresh program returns empty comments, type pinned to plate |
| `list_bookmarks` | (none) | Fresh program's bookmark census empty, total 0 |
| `rename_data` | `address:"00401000", new_name:"renamed_data"` | Data symbol rename commits; `symbol@401000=renamed_data` |
| `rename_label` | `address:"00401000", new_name:"renamed_label"` | Primary label rename commits; `symbol@401000=renamed_label` |
| `set_bookmark` | `address:"00401000", category:"probe", comment:"probe bookmark"` | Probe-category bookmark commits; `bookmark@401000:probe` |
| `set_comment` | `address:"00401000", text:"probe comment", type:"eol"` | EOL comment commits; `comment@401000:eol` |
| `set_decompiler_comment` | `address:"00401000", text:"probe decompiler comment"` | Decompiler-kind comment commits; `comment@401000:decompiler` |
| `set_disassembly_comment` | `address:"00401000", text:"probe disassembly comment"` | Disassembly-kind comment commits; `comment@401000:disassembly` |
| `set_plate_comment` | `address:"00401000", text:"probe plate comment"` | Plate comment commits; `comment@401000:plate` |

Class-level proofs cited by the catalogue: the execute default-deny refusal
(`access_denied`, nothing mutates) was proven verbatim for `rename_function`
in this suite and is uniform across the ghidra mutation tools; the address
grammar refusal was proven verbatim for `create_label` (`zzzz`); the
`target_unavailable` whole-call refusal was proven on the read side; the
batch malformed-entry validation refusal is the tags batch's scalar-`tag`
case, cited as the proven sibling shape for `batch_set_comments`.
