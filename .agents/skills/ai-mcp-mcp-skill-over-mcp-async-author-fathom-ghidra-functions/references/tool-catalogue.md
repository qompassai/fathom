# Fathom ghidra authoring — functions, prototypes, variables — tool catalogue

The per-tool contract for `ai-mcp-mcp-skill-over-mcp-async-author-fathom-ghidra-functions`.
The SKILL.md body carries the routing, the workflow, and a one-line summary per
tool; this file carries call shape, worked example, output and verification,
near-miss neighbours, and failure modes. Shared behaviour is stated once
below and applies to every tool unless its section says otherwise.

Provenance: generated from the tools' live schemas (fathom 0.9.9, tools/list
of 2026-12-19) plus reviewed operator enrichment, and proven against that
version (see Detail Files). That version dates the claims and makes no claim
about the server now running. Where this file and the live server disagree,
the live server wins — re-derive with `session_info` and a fresh tools/list.

In every example, `TARGET` is `"@ref:proof-subject-binary/subject.elf"`, the
eval fixture: a hand-crafted minimal ELF64 with entry at `00401000`.

## Shared contract

All 14 tools: provider `ghidra`, profile packs `ghidra` (and `full`),
`destructiveHint=false`, `openWorldHint=false`. The 12 execute (G2) tools
have `readOnlyHint=false`; the 2 read tools
(`find_next_undefined_function`, `validate_function_prototype`) have
`readOnlyHint=true`. Annotations are hints, not guarantees; the failure modes
are the contract.

Every tool requires `target` (string): a path under a configured target root.
All arguments are required strings except `set_parameter_type`'s `index`
(integer) and `find_next_undefined_function`'s `start` (optional string).
Each section lists only the arguments beyond `target`.

### Execute tools: envelope, verification, failure

A write returns the transactional G2 mutation envelope: `applied`, the
transaction state (committed), a postconditions finding verifying the
recorded effect, and `project_hash_before`/`after` (volatile project
digests, FORMAT D2 shape-safe — compare shape, never values).

Verify by the envelope, not the call: `applied` must be 1, the transaction
committed, and the postconditions string must read exactly as the tool's
section gives — anything else is a rollback, whatever the prose says. Then
re-read with the cluster's read-side sibling (signature/variables census for
functions; in sibling clusters, layout/enum census for types,
`get_comment`/`list_bookmarks` for annotations,
`get_function_tags`/`list_function_tags` for tags, `get_xrefs_*` for
references): the write is proven by the read-back, not the envelope alone.

Failure modes shared across the execute tools (the third applies to the
tools that take an `address` argument):

- **Default-deny.** With no `allow_tools` grant the call is refused
  `access_denied` naming the default-deny rule and nothing mutates — proven
  verbatim for `rename_function`; the class rule is uniform. Do not read the
  denial as an argument error.
- **Rollback.** Any failed precondition rolls the whole transaction back: the
  envelope reports the failure and the program is left as it was. A partial
  write is never the outcome, and a rolled-back call must be re-decided, not
  retried blind.
- **Address grammar.** An `address` argument outside the 1..=16 hex-digit
  grammar is refused at argument validation with `invalid_request` and no
  mutation batch runs (proven verbatim for `create_label` with `'zzzz'` in
  the same suite).

### Read tools: envelope and failure

A read returns an envelope of the finding(s) for the queried subject plus
coverage/matched accounting. Carry empty results as recorded states (empty
list / matched 0 / total 0), never as errors and never as missing fields. A
target that does not exist under the configured roots is a whole-call refusal
coded `target_unavailable` — no result is fabricated for a program that could
not be read (the pack-wide contract, proven on the read side of the suite).

### GHIDRA-F1: mutation-path type resolution (fathom 0.9.9)

Type names on the mutation path resolve **only** against the program's data
type manager (byte, dword, the ELF types — the 10 program types). An archive
builtin the read path happily validates (e.g. `int`) rolls the transaction
back with `artifact_operation_failed`, `'unknown data type: int'`. Validation
resolving a name does **not** make it creatable on 0.9.9. Stated directly for
`create_function_signature` and `set_function_prototype`; for the variable
tools it is the standing warning (their proven evals use the program type
`byte`, in the type argument or the setup prototype; archive builtins are
not separately proven there).

### Variable tools: the variable must already exist

`rename_variable`, `set_decompiler_variable_type`,
`set_local_variable_type`, and `set_parameter_type` address the function by
its entry address in the `function` argument, per the handlers' argument
parsing. The variable must exist before it can be renamed or typed: on a
fresh import entry has no parameters or locals (the read-side variables
census is empty), so the proven sequence is `set_function_prototype` first
(`'byte entry(byte x)'` creates `x`), then the variable tool.

## Tools

### `create_function` — Create a function at an address (Execute; G2)

Call: `address`, `name`. Example:
`{address: "00400100", name: "probe_fn", target: TARGET}`.
The address must lie inside a memory block's initialized bytes: `00400100`
is inside the segment but outside entry's body and works; an address outside
any block (e.g. `00401020`, past the block end) rolls back with
`'function not created'` — being inside the file is not enough.
Postcondition: `'function_created@400100=probe_fn'`. Proof: 1/1 PASS.
Not this tool: `find_next_undefined_function` is the read-side scout that
finds uncovered executable bytes worth turning into functions — scout, then
create. `delete_function` is the inverse act on an existing function;
creating and deleting are separate transactions with separate postconditions.

### `create_function_signature` — Create a function-signature data type from a prototype (Execute; G2)

Call: `name`, `prototype`. Example:
`{name: "ProbeSig", prototype: "byte probe_sig(byte x)", target: TARGET}`.
Creates a standalone signature data type in the DTM; every type in the
prototype must name a program data type (`byte` here) — archive builtins hit
GHIDRA-F1. Postcondition: `'signature=ProbeSig'`. Proof: 1/1 PASS.
Not this tool: `set_function_prototype` sets a prototype **on** an existing
function. `create_struct` creates a composite data type; a signature type is
a callable prototype record, not a layout.

### `delete_function` — Delete the function at an address (Execute; G2)

Call: `address`. Example: `{address: "00400100", target: TARGET}` (the suite
setup first creates `probe_fn` there). Deletion is by address only; there is
no name form and no undo in the envelope.
Postcondition: `'function!=deleted:400100'`. Proof: 1/1 PASS.
Not this tool: `create_function` is the inverse, but deletion does not
un-create history — re-creating is a new transaction.
`clear_function_comments` erases comments inside a function body; the
function itself survives.

### `find_next_undefined_function` — Next instructions (at or after `start`) that no function body covers (Read)

Call: optional `start`, which resumes the scan from an address. Example:
`{target: TARGET}`. On the fixture every executable initialized byte is
covered by entry's body, so the honest answer is the negative: found false,
`padding_only_gaps_skipped` 0. The tool reports the negative instead of
inventing a candidate. Proof: 1/1 PASS.
Not this tool: `create_function` creates at a chosen address; this read only
reports where undefined bytes remain — pair them. `analyze_function` (ghidra
read family, sibling lane) summarises an existing function; an undefined
region has no function to analyse until one is created.

### `rename_function` — Rename a function by its address (Execute; G2)

Call: `address`, `new_name`. Example:
`{address: "00401000", new_name: "renamed_entry", target: TARGET}` (entry →
renamed_entry). Postcondition: `'function@401000=renamed_entry'`.
Proof: 2/2 PASS — the rename commits, and the same call without an
`allow_tools` grant is refused `access_denied` with nothing applied (the
verbatim proof of the shared default-deny rule).
Not this tool: `rename_function_by_address` is the same rename op addressed
purely by address; use it when the current name is unknown. `rename_label`
renames the primary label symbol at an address (op `rename_symbol`); a
function rename changes the function's name, not every symbol at the address.

### `rename_function_by_address` — Rename the function at an address (Execute; G2)

Call: `address`, `new_name`. Example:
`{address: "00401000", new_name: "renamed_entry", target: TARGET}`.
The same `rename_function` op as `rename_function`, addressed purely by
address, with the identical postcondition
`'function@401000=renamed_entry'`. Use it when the current name is unknown or
untrusted; read the function census first if the address itself is in doubt.
Proof: 1/1 PASS.
Not this tool: `rename_function` is the named sibling form — choose by what
you hold, an address or a resolved function. `rename_global_variable` renames
the global symbol at an address (`rename_symbol`); the function there keeps
its name.

### `rename_global_variable` — Rename the global symbol at an address (Execute; G2)

Call: `address`, `new_name`. Example:
`{address: "00401000", new_name: "renamed_global", target: TARGET}`.
Renames the global symbol at the address (op `rename_symbol`) — the
symbol-table name for data at that address, not a function's local variable.
Postcondition: `'symbol@401000=renamed_global'`. Proof: 1/1 PASS.
Not this tool: `rename_data` is also a `rename_symbol` op, aimed at a data
item; this tool aims at the global symbol. Census first — both land on
symbols and the distinction is intent. `rename_variable` renames a
parameter/local **inside** a function; globals live outside any function body.

### `rename_variable` — Rename a function variable (Execute; G2)

Call: `function`, `variable`, `new_name`. Example:
`{function: "00401000", variable: "x", new_name: "renamed_var", target: TARGET}`,
after the setup prototype `'byte entry(byte x)'` creates `x` (see Variable
tools above). Postcondition: `'variable@401000=renamed_var'`. Proof: 1/1 PASS.
Not this tool: `set_parameter_type` / `set_local_variable_type` type an
existing variable; renaming changes its name only, and the variable must
exist — the prototype creates it. `rename_global_variable` renames a symbol
outside any function; variables are scoped to their function and addressed
through it.

### `set_decompiler_variable_type` — Set a decompiler variable's type (Execute; G2)

Call: `function`, `variable`, `type`. Example:
`{function: "00401000", variable: "x", type: "byte", target: TARGET}`, after
the setup prototype gives entry a byte parameter `x`. Types the
decompiler-view variable by name (op `set_variable_type`); the type must name
a program data type. Postcondition: `'variable_type@401000=byte'`.
Proof: 1/1 PASS.
Not this tool: `set_local_variable_type` is the same `set_variable_type` op
through the listing-side entry point — both land on the same postcondition,
so pick by which view you are working in, not by expected difference.
`set_parameter_type` types a parameter **by index**; this tool types a
variable **by name** in the decompiler view.

### `set_function_no_return` — Mark a function as no-return (Execute; G2)

Call: `address`. Example: `{address: "00401000", target: TARGET}`.
This changes downstream decompiler/analysis reading of every caller — verify
the function's exits (read-side census first) before setting it.
Postcondition: `'no_return@401000'`. Proof: 1/1 PASS.
Not this tool: `set_function_prototype` changes the signature text; no-return
is a separate function attribute with caller-side analysis consequences, not
part of the prototype string set here. `delete_function` removes the
function outright; no-return keeps it and changes how callers are read.

### `set_function_prototype` — Set a function's prototype from a C signature (Execute; G2)

Call: `address`, `prototype`. Example:
`{address: "00401000", prototype: "byte entry(byte x)", target: TARGET}`.
Every type in the signature must name a program data type — archive builtins
hit GHIDRA-F1. This is the setup step the variable tools depend on: it
creates the parameters they address.
Postcondition: `'prototype@401000=byte entry(byte x)'`, committed verbatim.
Proof: 1/1 PASS.
Not this tool: `validate_function_prototype` is the read-side pre-check for
the same signature text — run it first, but validation resolving an archive
builtin does not make the setter commit it. `create_function_signature`
creates a signature data type in the DTM; this tool sets the prototype on
the function itself.

### `set_local_variable_type` — Set a local variable's type (Execute; G2)

Call: `function`, `variable`, `type`. Example:
`{function: "00401000", variable: "x", type: "byte", target: TARGET}`, after
the setup prototype creates `x`. Op `set_variable_type` — the same op and
handler as `set_decompiler_variable_type`; the two are entry points, not two
mechanisms. Postcondition: `'variable_type@401000=byte'`. Proof: 1/1 PASS.
Not this tool: `set_decompiler_variable_type` is the same op via the
decompiler view, with the identical postcondition in the suite.
`set_parameter_type` types by parameter index rather than by variable name.

### `set_parameter_type` — Set one parameter's type by index (Execute; G2)

Call: `function`, `index` (integer), `type`. Example:
`{function: "00401000", index: 0, type: "byte", target: TARGET}`, after the
setup prototype creates the parameter. Index-addressed: confirm the
parameter order from the read-side signature/variables census before typing
by index. Postcondition: `'parameter@401000[0]=byte'`. Proof: 1/1 PASS.
Not this tool: `set_local_variable_type` types by variable name; this tool
types by index. `validate_function_prototype` validates a whole prototype
string; it does not re-type one parameter of an existing function.

### `validate_function_prototype` — Whether a C prototype's return and parameter types resolve in the program (Read)

Call: `prototype`. Example:
`{prototype: "int f(int x)", target: TARGET}`. The read-side gate for the
whole cluster: `'int f(int x)'` validates cleanly — valid true, zero
problems, not variadic, both parts resolving to the builtin `int` — because
the validation path resolves archive builtins, the exact resolution the G2
mutation path lacks (GHIDRA-F1). A clean validate does **not** guarantee
`set_function_prototype` will commit for archive-builtin types; validation is
necessary, not sufficient. Proof: 1/1 PASS.
Not this tool: `set_function_prototype` is the write this read gates.
`get_type_size` (ghidra read family, sibling lane) sizes one type expression;
this tool validates a whole prototype — return type, parameters, variadic
shape.

## Detail Files

- `references/tool-catalogue-proof.md` — the eval suite of record (ghidra.json,
  RUN 2026-12-19 against fathom 0.9.9, 135 PASS / 1 FAIL GHIDRA-F1, with
  primo mirror and results paths), the fixture the examples run against and
  the setup some calls assume, and the per-tool proof statements. Open with
  `muse.read` when a claim here needs its evidence, or before re-deriving
  this catalogue against a newer server.
