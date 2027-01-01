# Fathom ghidra annotation — labels, comments, bookmarks — tool catalogue

Per-tool contract detail for `ai-mcp-mcp-skill-over-mcp-async-annotate-fathom-ghidra`,
generated with the skill body from the tools' live schemas (fathom 0.9.9,
tools/list of 2026-12-19) plus reviewed operator enrichment. The SKILL.md
body carries the routing, the workflow, and a one-line summary per tool;
the sections below are the contract. Where this file and the live server
disagree, the live server wins — re-derive with `session_info` and a fresh
tools/list.

## Shared contract

All 17 tools: provider `ghidra`, profile packs `ghidra` (and `full`), and a
required `target` string — a path under a configured target root. Scalar
arguments are strings except `list_bookmarks`' `limit`/`offset` (integers)
and the batch arrays. In call shapes below, `[arg]` is optional; everything
else is required.

- **Execute tools (G2)** — all except the three reads. Annotations:
  readOnlyHint=false, destructiveHint=false, openWorldHint=false. Hints,
  not guarantees; the failure modes here are the contract.
- **Read tools** — `get_comment`, `get_plate_comment`, `list_bookmarks`.
  Annotations: readOnlyHint=true, destructiveHint=false,
  openWorldHint=false.
- **Address grammar:** an `address` argument is 1..=16 hex digits. One
  outside that grammar is refused at argument validation with
  `invalid_request` and no mutation batch runs (proven verbatim for
  `create_label` with `'zzzz'`).

### Execute envelope, verification, failure

Every execute call returns the transactional G2 mutation envelope:
`applied`, the transaction state, a postconditions finding verifying the
recorded effect, and `project_hash_before`/`after` (volatile project
digests — FORMAT D2 shape-safe; compare shape, never values).

Verify the envelope, not the call: in single-entry cases `applied` must be
1, the transaction must be committed, and the postconditions string must
read as quoted per tool below (suite fixture address `00401000`, rendered
`401000`) — anything else is a rollback, whatever the prose says. Batch
atomicity is the point: `applied` is the record, never assume per-entry
success from a submitted list. Then re-read with the cluster's read-side
sibling (`get_comment`/`get_plate_comment` for comments, `list_bookmarks`
for bookmarks): the write is proven by the read-back, not by the envelope
alone.

Failure modes, uniform across the ghidra mutation tools:

- Default-deny: with no `allow_tools` grant the call is refused
  `access_denied` naming the default-deny rule and nothing mutates (proven
  verbatim for `rename_function`). Do not read the denial as an argument
  error.
- Any failed precondition rolls the whole transaction back: the envelope
  reports the failure and the program is left as it was — a partial write
  is never the outcome, and a rolled-back call must be re-decided, not
  retried blind.

### Read envelope and failure

Reads return the finding(s) for the queried subject plus coverage/matched
accounting. Carry empty results as recorded states (empty list / matched 0
/ total 0), never as errors and never as missing fields. A target that does
not exist under the configured roots is a whole-call refusal coded
`target_unavailable` — no result is fabricated for a program that could not
be read.

## `batch_create_labels`

Create labels in one atomic batch (Execute; G2).
Call: `batch_create_labels(target, labels=[{address, name}, …])`.
Suite postcondition: `label@401000=batch_label`.
Not `create_label` (the single-label form; batch is one transaction over
many labels) and not `batch_set_comments` (comments are a different
annotation kind with different postconditions).

## `batch_delete_labels`

Delete labels in one atomic batch (Execute; G2).
Call: `batch_delete_labels(target, labels=[{address, name}, …])`.
Suite postcondition: `label@401000!=deleted`.
Entries name address+label pairs; a label that is not at its named address
is not some other label to delete. Not `delete_label` (single-label form)
and not `batch_create_labels` (the inverse batch; entry shapes mirror).

## `batch_set_comments`

Set comments in one atomic batch (Execute; G2).
Call: `batch_set_comments(target, comments=[{address, text, type}, …])`.
Suite postcondition: `comment@401000:eol`.
Malformed entries are refused at validation (the tags batch's scalar-`tag`
refusal is the proven sibling shape). Not `set_comment` (single comment,
`type` argument) and not `clear_function_comments` (erases all comments in
a function body — opposite direction).

## `clear_function_comments`

Clear every comment inside a function body (Execute; G2).
Call: `clear_function_comments(target, address)`.
Suite postcondition: `comments_cleared@401000`.
Bulk erase: it removes every comment kind in the body, not one address's
one kind — census the comments first (`get_comment` per address) if any
carry information. Not `delete_label`/`delete_bookmark` (single annotation
kinds by identity) and not `set_comment` (writes one comment).

## `create_label`

Create a label at an address (Execute; G2).
Call: `create_label(target, address, name)`.
Suite postcondition: `label@401000=probe_label`; the suite's adversarial
leg (`address:"zzzz"`) is refused `invalid_request` with nothing created.
Not `batch_create_labels` (one transaction over many labels, same
postcondition shape) and not `rename_label` (renames an existing primary
label — renaming a label you meant to create fresh forks the symbol table).

## `delete_bookmark`

Delete a bookmark at an address (Execute; G2).
Call: `delete_bookmark(target, address, category, [type])`.
Suite postcondition: `bookmark@401000!=deleted`.
Address+category identify the bookmark; optional `type` narrows it further.
Not `set_bookmark` (the inverse, same identity pair) and not `delete_label`
(labels are a separate annotation store; bookmarks census via
`list_bookmarks`).

## `delete_label`

Delete a label at an address (Execute; G2).
Call: `delete_label(target, address, name)`.
Suite postcondition: `label@401000!=deleted` (the negative form).
Not `batch_delete_labels` (batch form, one transaction) and not
`rename_label` (renames instead of removing).

## `get_comment`

Stored comments at one address, optionally of one type (Read).
Call: `get_comment(target, address, [type])`, where `type` is an enum:
`eol`, `plate`, `post`, `pre`, `repeatable`.
On a fresh import the answer is an empty comments list at the address — a
recorded absence, not an error. Unfiltered it returns the address's
comments across kinds; not `get_plate_comment` (pins the plate kind) and
not `set_comment` (the write side — read first).

## `get_plate_comment`

Stored plate comment at an address or a function's entry (Read).
Call: `get_plate_comment(target, [address], [function])` — `function` is an
alternative address source in the schema.
Fresh import: comments empty with type pinned to plate, so an empty result
is never confused with an all-kinds census (that is `get_comment`
unfiltered). Not `set_plate_comment` (the write side for the same kind).

## `list_bookmarks`

Bookmarks, optionally filtered by type or category, paged (Read).
Call: `list_bookmarks(target, [category], [type], [limit], [offset])`.
Fresh import: bookmarks empty, total 0. Program-wide census; matched/total
reporting keeps a page from posing as the whole census. Not `get_comment`
(comments at one address; bookmarks are a different store) and not
`set_bookmark` (the write side — census before and after a set/delete
round to prove the store's state).

## `rename_data`

Rename the data symbol at an address (Execute; G2).
Call: `rename_data(target, address, new_name)`.
Suite postcondition: `symbol@401000=renamed_data` (op `rename_symbol`).
Not `rename_global_variable`: the same `rename_symbol` op aimed at the
global symbol rather than the data item — distinct only in intent, both
land on the symbol, so census first to know which name you are replacing.
Not `apply_data_type` (defines data by applying a type; renaming presumes
the data and its symbol already exist).

## `rename_label`

Rename the primary label at an address (Execute; G2).
Call: `rename_label(target, address, new_name)`.
Suite postcondition: `symbol@401000=renamed_label` (op `rename_symbol`).
Not `rename_function` (renames the function; at an address holding both,
function and primary label are different names) and not `create_label`
(creates a new label rather than moving the existing primary one).

## `set_bookmark`

Set a bookmark at an address (Execute; G2).
Call: `set_bookmark(target, address, category, comment, [type])`.
Suite postcondition: `bookmark@401000:probe`.
Bookmarks are the annotator's own markers — category discipline is what
makes `list_bookmarks` filtering useful later. Not `list_bookmarks` (the
census that proves it landed) and not `set_comment` (listing text; a
bookmark is a categorised marker with its own store and deletion identity,
address+category).

## `set_comment`

Set a comment (eol/plate/post/pre/repeatable) at an address (Execute; G2).
Call: `set_comment(target, address, text, [type])` — `type` selects the
comment kind.
Suite postcondition: `comment@401000:eol`.
Not the kind-pinned siblings `set_plate_comment` /
`set_decompiler_comment` / `set_disassembly_comment` (each fixes its kind in
the tool so it cannot be mistyped here; same `set_comment` op underneath)
and not `batch_set_comments` (many comments, one transaction).

## `set_decompiler_comment`

Set the decompiler (EOL) comment at an address (Execute; G2).
Call: `set_decompiler_comment(target, address, text)`.
Suite postcondition: `comment@401000:decompiler`.
A `set_comment` op with the decompiler kind pinned by the tool, not by a
`type` argument. Not `set_comment` (general typed form) and not
`set_disassembly_comment` (disassembly comments live on the listing,
decompiler comments on the decompiled view).

## `set_disassembly_comment`

Set the disassembly (EOL) comment at an address (Execute; G2).
Call: `set_disassembly_comment(target, address, text)`.
Suite postcondition: `comment@401000:disassembly`.
A `set_comment` op with the disassembly kind pinned. Not
`set_decompiler_comment` (decompiled view, not the listing) and not
`set_comment` (general typed form of the same op).

## `set_plate_comment`

Set the plate comment at an address (Execute; G2).
Call: `set_plate_comment(target, address, text)`.
Suite postcondition: `comment@401000:plate`.
A `set_comment` op with the plate kind pinned — the function-header
comment the documentation tools also carry. Not `get_plate_comment` (the
read side that proves the plate landed; its fresh-program empty result is
the baseline) and not `set_comment` (general form).

## Detail Files

- `references/tool-catalogue-proof.md` — eval provenance (suite, run,
  branch, results path), the proof-subject-binary fixture, per-tool suite
  call arguments and pass counts, and which suite case proved each
  class-level claim. Open with `muse.read` when auditing a contract claim
  or reproducing a suite case.
