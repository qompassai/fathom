---
name: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-intake
description: >-
  Operate fathom's corpus intake gate: sandbox preflight, corpus declaration, screening into quarantine, declaration verification, and the post-extraction translation cue. Covers 5 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `intake_preflight`, `intake_declare`, `intake_screen`, `intake_verify_declaration`, `intake_cue_translation`. Use when an artefact or corpus must enter the estate through fathom's gate, a declaration must be built or checked, a screen verdict must be read, or a completed extraction must emit its ardor cue. Trigger keywords: fathom intake, intake_preflight, intake_declare, intake_screen, intake_verify_declaration, intake_cue_translation, corpus declaration, SCREEN verdict, quarantine.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - intake_preflight
    - intake_declare
    - intake_screen
    - intake_verify_declaration
    - intake_cue_translation
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19; census refresh 2026-12-21 — deployed surface is the 2026-12-21 build (337 tools, version string 0.9.15), see references/ground-truth.md
---

# Fathom intake — the corpus gate flow

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment.
> Census refresh (2026-12-21): the deployed fathom on primo is
> the 2026-12-21 build — `fathom doctor` reports 337 tools
> total / 336 available / 1 not_implemented, the binary's
> sha256 is `64e834b4…`, and `fathom --version` still prints
> "fathom 0.9.15" (the crate version string was not bumped
> by the deploy). The 0.9.9 derivation above is superseded
> as the statement of the live surface; the full probe is in
> `references/ground-truth.md`. Where this file and the live
> server disagree, the live server wins — re-derive with
> `session_info` and a fresh tools/list.

Intake is fathom's fail-closed front door for corpora. Nothing is screened that was not declared; nothing runs before the sandbox is provisioned and verified; every screen verdict is per-item and the run record is retained. The five tools below are one flow, in the order given — the workflow section states the ordering and the routing each verdict implies.

## The workflow — how the family composes

1. **`intake_preflight` first, always.** It provisions and verifies the intake sandbox (host primitives, user namespaces, the locked tool closure realised offline, sandbox-fallback pinned false). Any failure is a named refusal and nothing runs — do not proceed on a failed preflight, and do not retry by loosening the sandbox.
2. **`intake_declare`** over the corpus directory: path + sha256 per item, provenance, a named consumer. The declaration is the scope every later step answers to. It is written to `out` or to the server state's content-addressed declaration store. Note the annotation caveat: the tool is read-class but writes the declaration — treat it as a write for approval purposes.
3. **`intake_screen`** over the declaration: hash-verified intake, the model gates of record, sandboxed listing plus budgeted extraction into quarantine. Read the per-item `SCREEN_*` verdicts fail-closed: anything not clearly admitted stays in quarantine. The run record is retained under the server state dir; `detail: complete` returns it in full.
4. **`intake_verify_declaration`** is the cheap re-check, usable any time: per item present / hash-ok / mismatch / missing, *without* screening. Use it to detect drift between a declaration and the filesystem before deciding a screen is needed — it never substitutes for a screen.
5. **`intake_cue_translation`** is the exit door, not an intake step: after an extraction completes, it re-reads the extraction manifest, gates the named line (status OK + extract_rc 0, the §3 CLEARED sentence of record, placed tree present), fingerprints the placed tree, and writes the `fathom-translation-cue/1` cue into the ardor spool. Idempotent; a differing cue at the same spool name is a `CUE_CONFLICT` refusal, never an overwrite.

Routing: preflight failure → stop, fix the host, re-run preflight. Declaration mismatch (step 4) → re-declare or investigate the drift; never screen a declaration you know disagrees with the filesystem. Screen verdict not admitted → the item stays quarantined; the gate's word is the record.

## `intake_preflight`

Provision and verify the intake sandbox: host primitives, user namespaces, and the locked tool closure realised offline with sandbox-fallback pinned false; any failure is a named refusal and nothing runs

- Provider: `core` · class: `execute` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

No arguments. Call with an empty object `{}`.

Worked example (from the tool's probe/eval fixtures):

```json
intake_preflight({})
```

Probe (2026-12-19, primo): the call returned the refusal envelope — `SANDBOX_PREFLIGHT_REFUSAL`, check `closure`: the offline nix tool closure failed to realise on this host. That is the tool working as designed (fail-closed, named refusal, remediation stated), and it is the current live state of this box: intake screening cannot clear anything until the closure realises. The call can be slow (a closure build runs); the probe's first attempt exceeded 600 s under load.

### Output and verification

A bespoke envelope: either the provisioned-and-verified confirmation, or `{"preflight":"refused", refusal:{category, code, details, message, remediation}}`. Failures are named refusals (which primitive, which check), never a bare error.

Verify:
- A refusal names its check and remediation — verify by fixing exactly that primitive and re-running; never by re-running until it passes.
- Preflight success is a precondition record for a screen run, not a verdict on any artefact.

### Near-miss neighbours — when NOT to use this tool

- **`intake_screen`** — preflight provisions and verifies the sandbox and runs NOTHING else. Screening is a separate, later call — a passed preflight admits no artefact.

### Failure modes

- Execute-class and default-deny: without the operator naming `intake_preflight` in the config's `allow_tools`, every call returns `access_denied` — and the class check fires before argument validation, so even malformed calls show the denial (probed).
- Sandbox-fallback is pinned false: there is no degraded unsandboxed mode to fall back to, by design. A closure that cannot realise offline refuses.
- Slow under closure builds: budget minutes, not seconds, for a cold preflight.

### Proof

Proof: fathom eval suite core-stateful.json (fathom-evals/1.1) — 43 evals AUTHORED, NOT RUN as of 2026-12-19 (verdicts predicted only; see the fathom-evals record's AUTHORED-CORE-STATEFUL.md, incl. finding CORE-F12 on Execute-class positives).

---
## `intake_declare`

Build a corpus declaration (corpus-declaration/1: path + sha256 per item, provenance, named consumer) over a directory under a target root; the declaration is the scope every intake run answers to, and is written to `out` or to the server state's content-addressed declaration store

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `consumer` | string | no | The named consumer the declaration is authored for |
| `declared_by` | string | no | — |
| `origin_class` | string | no | — |
| `origin_name` | string | no | — |
| `out` | string | no | Declaration file to write, under a configured target root; absent writes the content-addressed store under the server state dir |
| `target` | string | yes | Directory under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
intake_declare({
  "consumer": "<named consumer>",
  "out": "<declaration file to write>",
  "target": "<corpus dir under a target root>"
})
```

Probe (2026-12-19): a 2-item directory → bespoke envelope `{declaration, items:2, sha256:"62cc2e0e…", target, tool}` and the corpus-declaration/1 file written to `out` (path + sha256 per item).

### Output and verification

A bespoke envelope naming the declaration file (or its content-addressed store location when `out` is absent), the item count, the declaration's own sha256, and the target. The declaration itself is corpus-declaration/1: per-item path + sha256, provenance (declared_by, origin_class, origin_name), and the named consumer.

Verify:
- The declaration's sha256 in the envelope is the scope's identity — record it; later verify/screen calls answer to exactly that hash.
- Follow with intake_verify_declaration to confirm the written declaration still matches the filesystem before any screen.

### Near-miss neighbours — when NOT to use this tool

- **`intake_verify_declaration`** — declare BUILDS the declaration (and writes it); verify checks an existing declaration against the filesystem. Building when you meant to check rewrites the scope of record.
- **`intake_screen`** — declaring admits nothing. The declaration is the scope; the screen is the judgement. A declared corpus is unscanned until screened.

### Failure modes

- Missing `target` → `invalid_request` (probed verbatim). A target outside the configured roots is refused.
- Annotation caveat (capability doc §3, verified against source): the tool is read-class and readOnly-annotated, but it WRITES the declaration to `out` or the store. Treat it as a write for approval and audit purposes — the annotation understates it.

### Proof

Proof: fathom eval suite core-stateful.json (fathom-evals/1.1) — 43 evals AUTHORED, NOT RUN as of 2026-12-19 (verdicts predicted only; see the fathom-evals record's AUTHORED-CORE-STATEFUL.md, incl. finding CORE-F12 on Execute-class positives).

---
## `intake_screen`

Run the screening pipeline over a declaration: hash-verified intake, the model gates of record, and sandboxed listing plus budgeted extraction into quarantine; per-item SCREEN_* verdicts, fail-closed, with the run record retained under the server state dir

- Provider: `core` · class: `execute` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `declaration` | string | yes | Declaration file under a configured target root |
| `detail` | string (enum: complete, summary) | no | Summary is the default; complete adds the full run record |

Worked example (from the tool's probe/eval fixtures):

```json
intake_screen({
  "declaration": "<declaration file under a target root>"
})
```

Probe (2026-12-19): the §8 declaration (2 items) screened → both items `SCREEN_HELD`, stat_card `{items_in:2, items_held:2, items_cleared:0, items_blocked:0, items_refused:0, bytes_hashed:85, bytes_extracted:0, model_scans:0, sandbox_invocations:0}`, envelope `exit_code:1` while the CLI exit was 0. With the sandbox closure unrealisable (see intake_preflight), screening holds everything rather than clearing it — fail-closed, as designed.

### Output and verification

A bespoke envelope: per-item outcomes with `SCREEN_*` verdicts, the run's `stat_card` (items in/held/cleared/blocked/refused, bytes hashed/extracted, archives listed/extracted, members seen, model scans, sandbox invocations and wall time), the `run_dir` of the retained run record under the server state dir, and the pipeline's own exit_code. `detail:complete` adds the full run record.

Verify:
- Read the stat_card against the declaration: items_in must equal the declaration's item count, and cleared+held+blocked+refused must account for every item.
- A HELD item is not a cleared item with a warning — held means quarantine, and the run record (run_dir) carries why.
- The envelope exit_code is the pipeline's; do not substitute the transport's success for it.

### Near-miss neighbours — when NOT to use this tool

- **`intake_verify_declaration`** — verify checks presence and hashes WITHOUT screening — no gates, no quarantine, no verdicts. Using verify where a screen is required lets ungated material pass as 'checked'.
- **`scan_model_artifact / scan_gguf_artifact`** — the scans gate single artefacts directly. The screen runs the gates of record as one stage of a declaration-scoped pipeline (hash-verified intake, sandboxed listing, budgeted extraction into quarantine) — different unit of work: a corpus under a declaration, not one file.

### Failure modes

- Execute-class and default-deny: without an `allow_tools` entry, every call returns `access_denied` before argument validation (probed).
- If the sandbox cannot be realised (preflight's closure), the screen holds everything — expect SCREEN_HELD across the board, not an error.
- Not idempotent: each screen is a new run with a new run record, even over an unchanged declaration.

### Proof

Proof: fathom eval suite core-stateful.json (fathom-evals/1.1) — 43 evals AUTHORED, NOT RUN as of 2026-12-19 (verdicts predicted only; see the fathom-evals record's AUTHORED-CORE-STATEFUL.md, incl. finding CORE-F12 on Execute-class positives).

---
## `intake_verify_declaration`

Verify a declaration against the filesystem without screening: per item present / hash-ok / mismatch / missing

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `declaration` | string | yes | Declaration file under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
intake_verify_declaration({
  "declaration": "<declaration file under a target root>"
})
```

Probe (2026-12-19): the §8 declaration verified → record `corpus-screen-declaration-verification/1`, `items_ok:2, items_bad:0`, per-item `{status:"ok", actual_bytes, actual_sha256}`.

### Output and verification

A bespoke envelope wrapping the verification record: the declaration's sha256, `items_ok` / `items_bad` counts, and per-item status — present / hash-ok / mismatch / missing — with actual bytes and sha256 for present items.

Verify:
- `items_bad > 0` names exactly which items drifted (mismatch vs missing are different facts — changed file vs gone file).
- The declaration_sha256 in the record must equal the declaration you intended to check; a verify of the wrong declaration is a verify of nothing.

### Near-miss neighbours — when NOT to use this tool

- **`intake_screen`** — verify performs NO screening: no model gates, no sandboxed extraction, no quarantine verdicts. A verified declaration can still screen HELD on every item.
- **`intake_declare`** — declare rebuilds the declaration from the filesystem as it is now — which erases the drift verify exists to detect. Verify first; re-declare only as a deliberate new scope.

### Failure modes

- Nonexistent declaration → error envelope `target_unavailable` (probed verbatim) — the check never ran.
- Verification is a read of the filesystem at call time; a file changed after the call is next call's fact, not this record's error.

### Proof

Proof: fathom eval suite core-stateful.json (fathom-evals/1.1) — 43 evals AUTHORED, NOT RUN as of 2026-12-19 (verdicts predicted only; see the fathom-evals record's AUTHORED-CORE-STATEFUL.md, incl. finding CORE-F12 on Execute-class positives).

---
## `intake_cue_translation`

Emit the fathom -> ardor translation cue (fathom-translation-cue/1) for a completed extraction: re-reads the extraction manifest, gates the named line (status OK + extract_rc 0, the §3 sentence CLEARED of record, the placed tree present), fingerprints the placed tree, and writes the cue into the ardor cue spool; idempotent, and a differing cue at the same spool name is a CUE_CONFLICT refusal, never an overwrite

- Provider: `core` · class: `execute` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `manifest` | string | no | Manifest file override, under a configured target root; absent uses the intake config's cue_manifest_path |
| `manifest_line` | integer | no | 1-based manifest line number |
| `slug` | string | no | The extracted game's slug; with manifest_line, both must agree |
| `spool_dir` | string | no | Cue spool directory override, under a configured target root; absent uses the intake config's cue_spool_dir |

Worked example (from the tool's probe/eval fixtures):

```json
intake_cue_translation({
  "manifest_line": 1,
  "slug": "<extracted game slug>"
})
```

Probe (2026-12-19): `{"slug":"no-such-game","manifest_line":999}` → stdout refusal envelope (exit 0): code `CUE_MANIFEST_UNREADABLE` — the intake config's default extraction manifest does not exist on this box, with remediation naming the config key / env var. No success was reachable in probe bounds (fabricating a manifest was out of scope); the refusal is the honest terminal evidence, and it demonstrates the gate firing.

### Output and verification

On success: the `fathom-translation-cue/1` cue written into the ardor cue spool, fingerprinted from the placed tree. On any gate failure: a refusal envelope `{outcome:"refused", refusal:{category:"cue.refusal", code, message, remediation}}` on stdout with exit 0 — read the outcome field, not the exit code.

Verify:
- The cue is idempotent: re-emitting the same line yields the same cue. A DIFFERING cue at the same spool name is a `CUE_CONFLICT` refusal, never an overwrite — treat a conflict as a stop, not a retry.
- Confirm the cue in the spool and the placed tree's fingerprint before telling ardor a translation is ready.

### Near-miss neighbours — when NOT to use this tool

- **`intake_screen`** — the cue is the exit door after a completed EXTRACTION, not an intake step: it reads the extraction manifest, not a declaration, and writes to the ardor spool, not quarantine.
- **`the extraction tools themselves (games pack)`** — the cue certifies a finished extraction line; it extracts nothing. Emitting a cue for an extraction that has not completed is exactly what its manifest-line gate refuses.

### Failure modes

- `{}` → `invalid_request`: "one of slug / manifest_line is required" (probed). With both given, they must agree.
- Execute-class and default-deny: `access_denied` without an `allow_tools` entry (probed, class check first).
- The manifest-line gate is conjunctive: status OK + extract_rc 0 + the §3 CLEARED sentence of record + the placed tree present. Any one missing → refusal naming which.

### Proof

Proof: fathom eval suite core-stateful.json (fathom-evals/1.1) — 43 evals AUTHORED, NOT RUN as of 2026-12-19 (verdicts predicted only; see the fathom-evals record's AUTHORED-CORE-STATEFUL.md, incl. finding CORE-F12 on Execute-class positives).

## Guardrails

- Preconditions: the artefact or corpus in hand is the one the task names, the sandbox preflight (intake_preflight) has passed, and a declaration exists before any screening runs — nothing is screened that was not declared.
- Forbidden: screening an undeclared artefact, or running any intake step before the sandbox is provisioned and verified; treating a SCREEN verdict as an Owner determination — screening routes items, §3-class determinations are the Owner's; emitting the translation cue for an extraction that did not complete.
- Stop conditions: preflight fails, the declaration does not verify, or a screen verdict routes an item to quarantine — stop that item's flow and name the verdict; the gate fails closed, never open.
- Owner-escalation acts: admitting a quarantined or excluded item, and any §3-class determination, are Owner acts, never lane acts.

## Outputs

- Artefacts: the intake acts of record — the preflight result, the corpus declaration, per-item SCREEN verdicts with their quarantine routing, the declaration-verification result, and, after a completed extraction, the ardor translation cue; the run record is retained.
- Homes: the intake store of record via the fathom tools; the calling lane's record home carries the pointers, not copies.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: every screen verdict is per-item and reconciles against the declaration it was screened under; declaration verification reads back before any extraction proceeds.
- Failure output: the tool's refusal verbatim, naming the target it failed on
