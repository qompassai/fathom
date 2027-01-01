---
name: ai-mcp-mcp-skill-over-mcp-async-prove-with-fathom
description: >-
  Package evidence into digest-sealed bundles, bind reconstruction claims into stored proofs, verify either one fresh, and write fathom-spec/1 spec records. Covers 6 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `export_evidence_bundle`, `verify_evidence_bundle`, `build_reconstruction_obligation_ledger`, `verify_reconstruction_proof`, `delete_reconstruction_proof`, `spec_record`. Use when evidence envelopes must be sealed into a verifiable bundle, a reconstruction's claims must be bound to its retained export as a proof and re-checked, a stored proof must be deleted by an operator, or a spec record must be written, validated, or diffed. Trigger keywords: export_evidence_bundle, verify_evidence_bundle, build_reconstruction_obligation_ledger, verify_reconstruction_proof, delete_reconstruction_proof, spec_record, reconstruction proof, obligation ledger, evidence bundle.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - export_evidence_bundle
    - verify_evidence_bundle
    - build_reconstruction_obligation_ledger
    - verify_reconstruction_proof
    - delete_reconstruction_proof
    - spec_record
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom evidence and reconstruction proofs

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Two distinct instruments live here, and SPEC §4.1.10 is explicit that neither substitutes for the other: an **evidence bundle** proves packaging integrity (these envelopes, sealed by digest, subjects re-hashed); a **reconstruction proof** proves claim-to-evidence binding (caller-authored claims bound by the server to a subject, a retained export, and a producer). `spec_record` is the third resident: the fathom-spec/1 document verb the rebuild lane writes from census envelopes.

## The workflow — how the family composes

**Reconstruction proof flow (metadata census → proof).** 1. Run the census/analysis tools over the subject and retain the export — a proof binds to the subject's *retained* export, so an export that was not retained cannot be proven against. 2. Author claims as structured facts, never free prose: `{claim_id, class, statement, evidence: [{inventory, key}]}`. The class must be one of SPEC §4.1.4's eleven, and its confidence is fixed by the class table — a build asserting higher confidence is refused. 3. **`build_reconstruction_obligation_ledger`** binds the claims: the server computes the record digests (never caller-supplied), binds subject (SHA-256), export (digest), and producer (version, catalog digest, source revision), and stores the proof. Despite its read-class annotation, this tool writes server state — treat it as a write. 4. **`verify_reconstruction_proof`** re-checks fresh on every call: per-claim outcomes plus an aggregate verdict. An undischarged or failed claim blocks the reconstruction conclusion fail-closed; a `coverage` claim is gate-critical — a reconstruction over a partially seen program must not be stated as complete. 5. **`delete_reconstruction_proof`** is the operator verb for retiring a stored proof; it is a destructive write in effect (a repeat call finds no proof and refuses — that refusal is information), whatever its annotation says.

**Evidence bundle flow.** Collect the evidence envelopes a run produced → `export_evidence_bundle` seals them (digest over the package) → any later reader runs `verify_evidence_bundle`, which checks the digest and re-hashes the subjects. A proof is an ordinary result for packaging: a bundle may include one, and the bundle digest then covers it — but `verify_evidence_bundle` still does not verify the proof's claims, and `verify_reconstruction_proof` does not verify a bundle's packaging.

**Spec records.** `spec_record` operation `write` turns a `census_cubism_model` evidence envelope into a fathom-spec/1 document (requires title, fingerprint, author, origin_lane, content_label); `validate` checks a spec against the contract and resolves evidence pointers when a census is given; `diff` compares a spec against one model of a ground-truth census. Specs carry statements and evidence pointers only — no copied code, text, or assets.

## `export_evidence_bundle`

Package evidence envelopes into a digest-sealed bundle

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `results` | array | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
export_evidence_bundle({
  "results": [
    "<evidence envelope>",
    "<evidence envelope>"
  ]
})
```

Probe (2026-12-19): bundling the compare_artifacts envelope → `{bundle_digest:"19381156…", count:1, results:[…echoed…]}`; bundling the scan_model_artifact envelope → a different digest (`a03babc4…`). The digest moves with the membership, as it must.

### Output and verification

A bespoke object: `bundle_digest` (the seal), `count`, and the member envelopes echoed under `results`. No tool/status fields — the digest is the headline.

Verify:
- Hand the output to verify_evidence_bundle: the digest is only a claim until the verifier re-hashes the subjects.
- Two bundles over the same envelopes must produce the same digest; a digest change means a member changed.

### Near-miss neighbours — when NOT to use this tool

- **`verify_reconstruction_proof`** — SPEC §4.1.10: the bundle verifier checks packaging integrity and subject agreement; the proof verifier checks claim-to-evidence binding. Neither substitutes for the other — a sealed bundle can carry an unverified proof, and a verified proof can sit in a broken bundle.

### Failure modes

- `results` not an array → `invalid_request`: "argument 'results' must be an array" (probed verbatim); missing → same class.
- Read-class annotation notwithstanding, treat the output as a new artefact to be stored by the caller — the tool packages and returns; custody of the bundle is yours.

### Proof

Proof: fathom eval suite core-stateful.json (fathom-evals/1.1) — 43 evals AUTHORED, NOT RUN as of 2026-12-19 (verdicts predicted only; see the fathom-evals record's AUTHORED-CORE-STATEFUL.md, incl. finding CORE-F12 on Execute-class positives).

---
## `verify_evidence_bundle`

Verify a bundle's digest and re-hash its subjects

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `bundle` | object | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
verify_evidence_bundle({
  "bundle": "<the export_evidence_bundle output object>"
})
```

Probe (2026-12-19): the bundle over the scan envelope → `subject_verification` finding, `claimed_sha256 == actual_sha256`, `match:true`. Contrast: the bundle whose member carried no subject → status `partial`, coverage examined 0 of 1, unknown naming 'bundle member carries no subject identity to cross-check'. Partial is the honest ceiling for subject-less members.

### Output and verification

Standard envelope: per-member `subject_verification` findings with claimed vs actual sha256 and `match`, coverage over the bundle's members, and unknowns for members with no subject identity to re-hash.

Verify:
- `match:true` per subject is the verdict; envelope status `partial` means some members could not be cross-checked — read the unknowns before calling the bundle verified.
- The digest check and the subject re-hash are both required; either alone is half the verification.

### Near-miss neighbours — when NOT to use this tool

- **`export_evidence_bundle`** — export CREATES the seal; verify checks it. Re-exporting a drifted set produces a fresh, valid bundle over different evidence — the original bundle's failure disappears. Verify the bundle you were given.
- **`verify_reconstruction_proof`** — packaging integrity vs claim binding (SPEC §4.1.10). A bundle can verify while the proof inside it fails its claims, and vice versa.

### Failure modes

- Missing `bundle` → `invalid_request`: "argument 'bundle' is required" (probed verbatim). The argument is the export envelope OBJECT, not a path.
- A tampered member fails its subject's match; a tampered digest fails the bundle. The two failures name different attacks — read which one fired.

### Proof

Proof: fathom eval suite core-stateful.json (fathom-evals/1.1) — 43 evals AUTHORED, NOT RUN as of 2026-12-19 (verdicts predicted only; see the fathom-evals record's AUTHORED-CORE-STATEFUL.md, incl. finding CORE-F12 on Execute-class positives).

---
## `build_reconstruction_obligation_ledger`

Bind caller-authored reconstruction claims to the subject's retained export: server-computed record digests, subject/export/producer bindings, stored as a verifiable proof

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `claims` | array | yes | Claims to bind: {claim_id, class, statement, evidence: [{inventory, key}]}; record digests are computed by the server, never supplied |
| `detail` | string (enum: complete, summary) | no | Summary is the default; complete adds the stored proof body |
| `export_mode` | string (enum: video-ingest) | no | Bind the subject's retained video ingest document (YouTube-RE lane) instead of a Ghidra export; 'function' does not apply |
| `function` | string | no | Bind the per-function dossier export for this function instead of the overview export |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
build_reconstruction_obligation_ledger({
  "claims": [
    {
      "claim_id": "c1",
      "class": "coverage",
      "evidence": [
        {
          "inventory": "overview",
          "key": "<subject name>"
        }
      ],
      "statement": {
        "covers": "<subject name>"
      }
    }
  ],
  "target": "<subject under a target root>"
})
```

Probe (2026-12-19): no success was reachable in probe bounds — the deepest call (a well-formed `coverage` claim with a locator) reached a `configuration_invalid` refusal: Ghidra rejects its project path because the state_dir contains a dot-prefixed element (`.local`), and the error names the remediation (a state_dir with no dot-prefixed elements). The validation ladder below was mapped verbatim on the way. NOTE: the XDG default state_dir `~/.local/state/fathom` always contains `.local` — see Failure modes.

### Output and verification

On success: the stored proof — server-computed record digests binding the claims to (a) the subject by SHA-256, (b) the retained export by digest, (c) the producer by version + catalog digest + source revision. `detail:complete` adds the stored proof body; summary is the default. The proof is stored server-side, keyed for verify_reconstruction_proof.

Verify:
- Immediately re-check with verify_reconstruction_proof: a stored proof that does not verify fresh was never bound.
- Record the proof_id and the subject's sha256 together; a proof detached from its subject identity is unfindable and unverifiable.

### Near-miss neighbours — when NOT to use this tool

- **`verify_reconstruction_proof`** — build BINDS and stores; verify re-checks. Building a second proof over the same claims is not a re-verification of the first.
- **`spec_record`** — a spec record is a document of statements + pointers; a proof binds claims to a subject, a retained export, and a producer, with server-computed digests. A spec is not evidence of its own claims.

### Failure modes

- **Default-config blocker (found by probe, 2026-12-19):** Ghidra's project locator rejects any state_dir path containing a dot-prefixed element — and the XDG default `~/.local/state/fathom` always contains `.local`. Under a default config this tool fails with `configuration_invalid` until state_dir is set to a dot-free path (the error itself names this remediation).
- Claim class outside SPEC §4.1.4's eleven → refused by name (probed: `code`, `data`, `asset`, `runtime`, `function`, `module`, `behaviour`, `structure`, `semantics` all refused; `coverage` accepted). The table grows by SPEC amendment, not caller invention.
- Prose statement → refused: 'statement must be an object of facts, not prose' (probed). Empty evidence → refused: 'a claim with no locator can never bind' (probed).
- Asserting confidence above the class table's ceiling for a class is refused at build; verification never raises confidence.
- Annotation caveat (capability doc §3): read-class/readOnly-annotated, but the tool STORES the proof — it writes server state. Treat it as a write.

### Proof

Proof: fathom eval suite core-stateful.json (fathom-evals/1.1) — 43 evals AUTHORED, NOT RUN as of 2026-12-19 (verdicts predicted only; see the fathom-evals record's AUTHORED-CORE-STATEFUL.md, incl. finding CORE-F12 on Execute-class positives).

---
## `verify_reconstruction_proof`

Re-check a stored or inline reconstruction proof against the subject and the retained export: per-claim outcomes and an aggregate verdict, computed fresh on every call

- Provider: `core` · class: `read` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `claim_ids` | array | no | Verify only these claims of the proof |
| `detail` | string (enum: complete, summary) | no | Summary is the default; complete adds the proof body |
| `proof` | object | no | An inline proof object (supply this or proof_id) |
| `proof_id` | string | no | A stored proof's id (supply this or proof) |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
verify_reconstruction_proof({
  "proof_id": "<stored proof id>",
  "target": "<subject under a target root>"
})
```

Probe (2026-12-19): `{"target":…, "proof_id":"no-such-proof"}` → `invalid_request`: "no stored proof 'no-such-proof' for this subject". No success was reachable in probe bounds — no proof could be built under the probe config (see the ledger tool's state_dir blocker). The success contract below is from SPEC §4.1.6/§4.1.7.

### Output and verification

Per-claim outcomes plus an aggregate verdict, computed fresh on every call: each claim is checked field-by-field against its bound record in the retained export (extra record fields are not the claim's business; a statement key the record does not carry is a contradiction). Video-lane rules add `gap_spanned` failures and the `conflict_cap` aggregate cap where the bound ingest carries them.

Verify:
- The aggregate is the gate: an undischarged or failed claim blocks the reconstruction conclusion fail-closed (§4.1.8 maps the verdict for consumers).
- `coverage` claims are gate-critical — an unverified coverage claim means the reconstruction covers a partially seen subject, whatever the other claims say.
- Verification runs no provider, spawns no process, and writes nothing — a verdict that needed the subject changed is not from this tool.

### Near-miss neighbours — when NOT to use this tool

- **`verify_evidence_bundle`** — bundle verification checks packaging; proof verification checks claim-to-evidence binding against the subject and the retained export (SPEC §4.1.10). Neither substitutes.
- **`build_reconstruction_obligation_ledger`** — rebuilding a proof is not re-verifying the stored one. Verify the proof of record; build only for new claims.

### Failure modes

- Neither `proof` nor `proof_id` → `invalid_request`: 'supply either proof or proof_id' — and this check fires BEFORE the missing-target check (probed).
- Unknown proof_id → `invalid_request` naming the missing proof (probed verbatim). A typo'd id and a deleted proof are indistinguishable here — check delete history before concluding forgery.
- An ID-array-only proof (bare identifiers, no locators or digests) fails every such claim by design (SPEC §4.1.11 adversarial obligation 1); a proof replayed against a one-byte-different subject is refused (obligation 2).

### Proof

Proof: fathom eval suite core-stateful.json (fathom-evals/1.1) — 43 evals AUTHORED, NOT RUN as of 2026-12-19 (verdicts predicted only; see the fathom-evals record's AUTHORED-CORE-STATEFUL.md, incl. finding CORE-F12 on Execute-class positives).

---
## `delete_reconstruction_proof`

Delete one stored reconstruction proof for a subject (operator verb)

- Provider: `core` · class: `execute` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `proof_id` | string | yes | — |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
delete_reconstruction_proof({
  "proof_id": "<stored proof id>",
  "target": "<subject under a target root>"
})
```

Probe (2026-12-19): a delete against a nonexistent proof → `invalid_request`: "no stored proof 'no-such-proof' for this subject". No success was reachable in probe bounds (no proof could be built under the probe config — see the ledger tool's state_dir blocker).

### Output and verification

On success: the stored proof for the subject is removed from the proof store. Retention is otherwise indefinite in v1 (SPEC §4.1 Q4) — this verb is the only eviction path, and it is an operator act.

Verify:
- Verify the proof first and record its aggregate verdict in the lane record — after deletion, the proof itself is gone and the record is all that remains.
- Re-run verify_reconstruction_proof with the same id after deletion: it must report the proof missing. Anything else means the delete did not land.

### Near-miss neighbours — when NOT to use this tool

- **`verify_reconstruction_proof`** — verify before you delete: deletion retires the proof of record, and verify is how you know what you are retiring. After deletion, verify can only report the proof missing.

### Failure modes

- Execute-class and default-deny: `access_denied` without an `allow_tools` entry, before argument validation (probed).
- Nonexistent proof → `invalid_request` (probed verbatim). A repeat delete finds no proof and refuses — that refusal is information (the capability doc §3 makes the same point), not an error to suppress.
- Annotation caveat (capability doc §3): destructiveHint is false, but this is the clearest destructive write on the core surface — a delete. Gate it as one; the annotation understates it.

### Proof

Proof: fathom eval suite core-stateful.json (fathom-evals/1.1) — 43 evals AUTHORED, NOT RUN as of 2026-12-19 (verdicts predicted only; see the fathom-evals record's AUTHORED-CORE-STATEFUL.md, incl. finding CORE-F12 on Execute-class positives).

---
## `spec_record`

Write, validate, or diff a fathom-spec/1 spec record (rebuild lane R11). operation "write" turns a census_cubism_model evidence envelope into a spec document under output_dir (requires title, fingerprint, author, origin_lane, content_label); "validate" checks a spec against the fathom-spec/1 contract and resolves evidence pointers when census is given; "diff" compares a spec against one model of a ground-truth census (requires reference, census, model). Specs carry statements and evidence pointers only — no copied code, text, or assets

- Provider: `spec` · class: `execute` ·
  profile packs: `core` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `author` | string | no | write: RE-side author for the separation record |
| `both_sides` | string | no | write: honesty note when one agent worked both sides of the title |
| `census` | string | no | validate/diff: census envelope path under a configured target root |
| `content_label` | string (enum: restricted, general) | no | write: Bloch content label |
| `fingerprint` | string | no | write: title build fingerprint (SHA-256 hex) |
| `model` | string | no | diff: model name inside the reference census |
| `operation` | string (enum: diff, validate, write) | yes | — |
| `origin_lane` | string | no | write: Bloch origin lane |
| `output_dir` | string | no | write: output directory under a configured target root |
| `reference` | string | no | diff: ground-truth census path under a configured target root |
| `target` | string | yes | Path under a configured target root (census envelope for write; spec for validate/diff) |
| `title` | string | no | write: title id |

Worked example (from the tool's probe/eval fixtures):

```json
spec_record({
  "operation": "validate",
  "target": "<spec or census document under a target root>"
})
```

Probe (2026-12-19): `validate` against a non-spec JSON → a complete contract verdict: `valid:false`, `rules_checked:13`, 10 named violations (SPEC_VERSION, SPEC_ID, TITLE_MISSING, UNIT_MISSING, STATEMENTS_MISSING, …). Validate succeeding as a call and the document failing validation are both the tool working. A real `write` needs a genuine census_cubism_model envelope (games pack); write was not probed.

### Output and verification

Per operation. `validate`: an envelope whose finding carries `valid`, `evidence_resolved`, `rules_checked`, and named `violations[]` with rule codes. `write`: the fathom-spec/1 document under `output_dir`. `diff`: the comparison of a spec against one model of a ground-truth census.

Verify:
- Read `valid` and the violation codes — a validate call that returns is not a spec that passed.
- Specs carry statements and evidence pointers only: if a spec document contains copied code, text, or assets, it is malformed by contract regardless of what validate said about its shape.

### Near-miss neighbours — when NOT to use this tool

- **`build_reconstruction_obligation_ledger`** — the ledger binds CLAIMS about a subject to a retained export as a stored proof; a spec record is a fathom-spec/1 DOCUMENT (statements + evidence pointers) written from a census envelope. Different artefacts, different verifiers.
- **`census_cubism_model (games pack)`** — that census PRODUCES the envelope spec_record's write consumes. Writing a spec from anything else is refused — the writer's census source is the Cubism census (probed).

### Failure modes

- Execute-class and default-deny: `access_denied` without an `allow_tools` entry, before argument validation (probed).
- `write` against a census envelope with no cubism_census finding → `unsupported_target` (probed verbatim).
- `validate` on non-JSON → `artifact_integrity_mismatch` naming the parse failure (probed).
- Missing `target` → `invalid_request` (probed verbatim). Per-operation required fields (title/fingerprint/author/origin_lane/content_label for write; reference/census/model for diff) refuse when absent.

### Proof

Proof: fathom eval suite core.json (fathom-evals/1.1), RUN 2026-12-19 against 0.9.9 — 44 evals, 41 PASS, 3 FAIL kept as contract findings (primo mirror evals/suites/core.json, branch pax/fathom-evals-20261219; results evals/results/2026-12-19-0.9.9-core.json). spec_record 6/7 — the lifecycle eval FAILs on a fixture defect (FX-SPEC-1); a manual probe with a handler-shaped census proved the tool itself works.

## Guardrails

- Preconditions: the evidence envelopes or census export in hand are the ones the task names, and an export the proof binds to was retained — a proof cannot bind to an export that was not retained.
- Forbidden: treating an evidence bundle as a reconstruction proof or the reverse — SPEC §4.1.10 is explicit that neither substitutes for the other; authoring claims as free prose instead of structured facts of a named class, or asserting a confidence above the class table's fixed value; caller-supplying record digests — the server computes them, never the caller.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: deleting a stored reconstruction proof (delete_reconstruction_proof) is a destructive operator act under its own authorization, never a cleanup step inside a proof run.

## Outputs

- Artefacts: the fathom proof artefacts — digest-sealed evidence bundles and their verification results, reconstruction obligation ledgers binding claims to subject, retained export, and producer, per-claim verification outcomes with the aggregate verdict, and fathom-spec/1 spec records.
- Homes: the calling lane's record home; stored proofs live in the server's proof store, addressed by their record identity.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: a bundle verifies by digest re-check and subject re-hash; a proof verifies fresh on every verify call, and an undischarged or failed claim blocks the reconstruction conclusion fail-closed.
- Failure output: the tool's refusal verbatim, naming the target it failed on
