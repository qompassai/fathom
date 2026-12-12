<!-- #################################################################
<!-- /qompassai/format.md
<!-- Qompass AI Format
<!-- SPDX-License-Identifier: Apache-2.0
<!-- Copyright (c) 2026 Qompass AI
<!--
<!-- Licensed under the Apache License, Version 2.0 (the "License");
<!-- you may not use this file except in compliance with the License.
<!-- You may obtain a copy of the License at:
<!--   http://www.apache.org/licenses/LICENSE-2.0
<!--
<!-- Unless required by applicable law or agreed to in writing, software
<!-- distributed under the License is distributed on an "AS IS" BASIS,
<!-- WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
<!-- See the License for the specific language governing permissions and
<!-- limitations under the License.
<!-- ################################################################# -->
# Capability doc — fathom

- **Server:** fathom 0.2.0 (`ai.qompass/fathom`)
- **Implementation:** rmcp
- **Protocol era:** 2026-07-28
- **Transport:** stdio
- **Profile of record:** `core` — the default profile, exactly as the `/opt/fathom` invocation launches it (`fathom serve`, no `--profile`, no config file: restrictive defaults)
  - Supplementary probe: `--profile full`, used only for the catalog-wide counts and the §3 family annex
- **Surface of record:**
  - The installed server at `/opt/fathom/bin/fathom` (live probe 2026-12-11; its `session_info` reports `source_revision` `8da45a2a6a84b87f0b72007a85d292af678ab4cf`, the tip this doc's branch is based on)
  - This repo's source at that commit
- **Evidence rule:** every claim below traces to a live probe of the installed server (2026-12-11) or to source in this tree — file and line named where it matters.
- **Scope:** this doc is descriptive and prescriptive only; it changes no code.

---

## Format spec — the fixed section set for every fleet capability doc

- Every fleet MCP server carries one capability doc in its repo's docs, following this exact section set, in this order:
  - **0. Header**
    - Server name, version, registry name, implementation, protocol era, transport
    - The surface of record (installed binary / card / specs) and the date of the probe the doc rests on
    - Example:
    ```markdown
    # Capability doc — fathom

    - **Server:** fathom 0.2.0 (`ai.qompass/fathom`)
    - **Implementation:** rmcp
    - **Protocol era:** 2026-07-28
    - **Transport:** stdio
    - **Profile of record:** `core` — the default profile, exactly as the `/opt/fathom` invocation launches it
    - **Surface of record:** the installed server at `/opt/fathom/bin/fathom` (probe date 2026-12-11)
    ```
  - **1. Instructions**
    - The server's `instructions` string, drafted to the surveyed pattern (see the fleet instructions survey)
    - First line ≤ 250 chars carrying the key rule (some clients show only the first 250 chars of a deferred server's first line)
    - Call rules paired with skip rules
    - Failure behaviour stated
    - Total ≤ 2,048 chars (the known client truncation ceiling)
    - The doc prints the string verbatim and its two counts
    - Example (excerpt — the string as entered, first and last lines shown):
    ```json
    "instructions": "Call session_info first: it reports the launched tool profile, the catalog digest, and which tools are available — fathom's tool list is profile-shaped, so never assume a tool exists until session_info or tools/list shows it.\n…\nTool availability in _meta.fathom.availability is part of the answer: a not_implemented tool (e.g. list_open_programs) is listed by design and will refuse; pick the available sibling it names."
    ```
  - **2. Capability declarations**
    - Field by field, alphabetical (completions, experimental, extensions, logging, prompts, resources, tools)
    - Current declaration (from a live discover/probe or the code)
    - Recommended declaration
    - The behaviour that backs it — or why it stays undeclared
    - No recommended declaration without the behaviour that backs it
    - Example (one field, entered as fathom enters it):
    ```json
    "resources": {}
    ```
    - Example (the field's doc entry):
    ```markdown
    - **Current:** declared `{}`
    - **Recommended:** keep `{}`
    - **Why:** `list_resources` returns exactly one resource (the MCP Apps surface index) and `read_resource` renders it from a live registry snapshot; no `subscribe` (no update notifications exist) and no `listChanged` (the list is static per launch).
    ```
  - **3. Per-tool annotations**
    - A table over *every* tool from a live `tools/list`
    - The four hints (readOnly, destructive, idempotent, openWorld)
    - Current value (or "unset → spec default") and recommended value
    - Each justified by what the tool does in code
    - The meaning of each hint, with its spec citation
    - Example (one tool's row, and the profile it comes from):
    ```markdown
    | session_info | T | F | unset → F | F | Server identity, catalog digest, and tool availability; a pure read of registry state. |
    ```
    ```json
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
    ```
  - **4. Completions candidates**
    - Which prompt arguments / resource-template variables should complete, and from which server-held set
    - If no surface exists where completions apply, the doc says so plainly, with the evidence
    - Example (the exchange a candidate would serve):
    ```json
    → { "method": "completion/complete",
        "params": {
          "ref": { "type": "ref/prompt", "name": "recall" },
          "argument": { "name": "note", "value": "dec" } } }

    ← { "result": { "completion": {
          "values": ["decisions.md", "december-walk.md"],
          "total": 2, "hasMore": false } } }
    ```
    - Example (the no-surface verdict, as fathom's doc states it):
    ```markdown
    - **Verdict: none.** Live probes return `method not found` for both `prompts/list` and `resources/templates/list`, and the single resource is a fixed URI with no template variables — there is no argument surface a `completion/complete` handler could serve.
    ```
  - **5. Structured-output candidates**
    - Which tools should declare `outputSchema` and return `structuredContent` (schema shape sketched for the top candidates)
    - Which stay text, and why
    - Example (one candidate's declaration):
    ```json
    "outputSchema": { "type": "object", "properties": { "product": { "type": "string" }, "catalog_digest": { "type": "string" }, "tools_total": { "type": "integer" }, "tools_available": { "type": "integer" } }, "required": ["product", "catalog_digest", "tools_total", "tools_available"] }
    ```
  - **6. Gaps summary**
    - The delta between current and recommended, ordered by value
    - The implementation backlog this doc creates
    - Example (one gap entry):
    ```markdown
    - **1. No `instructions`.**
      - The highest-leverage gap: every client session currently meets fathom as a bare, profile-shaped tool list.
      - Fix: set the §1 string in `get_info`. One string, no surface change.
    ```

---

## 1. Instructions

- **Current state: none.**
  - A live `server/discover` against the installed server returns `supportedVersions`, `capabilities`, and `serverInfo` (in `_meta`) — no `instructions`.
  - In source, `get_info` (`crates/fathom-mcp/src/server.rs`, `impl ServerHandler for FathomServer`) builds server info and capabilities only; no instructions are set anywhere in the tree.
- **Counts:** 1,406 chars total; first line 225 chars.
- **Cite:** [MCP schema — `instructions` on the discover/initialize result](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter:**

```json
"instructions": "Call session_info first: it reports the launched tool profile, the catalog digest, and which tools are available — fathom's tool list is profile-shaped, so never assume a tool exists until session_info or tools/list shows it.\nFathom is the fleet reverse-engineering server: evidence-first analysis of native binaries, games, managed and web artefacts, models, and captures, organised by provider packs (core by default; ghidra, unity, unreal, game, web and more under other profiles).\nRead-class tools always run. Observe- and execute-class tools are denied unless the server's config allow-lists them by name; under the restrictive default they refuse — read the refusal, do not retry or route around it.\nEvery path argument must sit under a configured target root; with no roots configured, target tools refuse. Digests, verdicts, and proof bindings are computed by the server — never supply, invent, or approximate one.\nIf the task is not reverse engineering or artefact intake, do not call fathom at all.\nFailures are isError results whose text is the error envelope: read its code (access_denied, invalid_request, and the SCREEN_* verdicts) and stop — a refusal is policy working, not an error to retry past.\nTool availability in _meta.fathom.availability is part of the answer: a not_implemented tool (e.g. list_open_programs) is listed by design and will refuse; pick the available sibling it names."
```

- **Drafting notes** — each rule forced by the live surface or the source:
  - The profile rule is the key rule: the launched profile decides the tool list (D-910 profiles, `crates/fathom-core/src/config.rs`). The default launch serves `core` (15 tools live); `--profile full` serves 272.
  - The allow-list rule is `crates/fathom-core/src/policy.rs` `decide()`: `Read` is always allowed; `Observe`/`Execute` are allowed only when named in `config.allow_tools`. The probe launch has `allow_tools: []` (from live `session_info`), so every observe/execute call under it is an `access_denied` envelope.
  - The target-root rule is live: the probe's `session_info` reports `target_roots: 0`.
  - The refusal rule matches the carriage in `crates/fathom-mcp/src/server.rs` `run_call()`: a domain failure is an `isError` result whose text is the canonical error envelope, with no `structuredContent`.
- **Maintenance note:** if the default profile or the restrictive default's allow-list posture changes, the first and third lines must be re-drafted in the same act.

## 2. Capability declarations

- **Source:** the live `server/discover` result (installed server, default `core` launch, 2026-12-11).
- **Current declarations, as returned:**

```json
"capabilities": {
  "extensions": { "io.modelcontextprotocol/tasks": {}, "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } },
  "resources": {},
  "tools": {}
}
```

- **Net:**
  - The declared set is already honest.
  - The only capability-class gap is not in this object at all — it is the missing `instructions` (§1), which the era carries on the discover result, not inside `capabilities`.

### completions

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - No surface exists for completions to attach to: live `prompts/list` and `resources/templates/list` both return `method not found` (see §4).
  - Declaring it would promise a handler with nothing to complete.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (only if a surface existed — fathom enters nothing):

```json
"completions": {}
```

### experimental

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server offers no experimental, non-standard capability.
  - Everything it does is in the era's core surface or the two declared extensions.
  - Its estate-specific facts (`class`, `provider`, `availability`) ride in each tool's `_meta.fathom`, which is tool metadata, not a capability.
- **Cite:** [MCP schema — `experimental` capability map](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter** (fathom enters nothing):

```json
"experimental": {}
```

### extensions

- **Current:** `io.modelcontextprotocol/tasks: {}` and `io.modelcontextprotocol/ui` with `mimeTypes: ["text/html;profile=mcp-app"]`
- **Recommended:** keep both, unchanged
- **Why:**
  - Tasks is backed in code: `get_info` enables tasks (`enable_tasks()`), and `crates/fathom-mcp/src/tasks.rs` implements the Tasks extension for long-running tools.
  - The UI extension is backed in code: `crates/fathom-mcp/src/app.rs` serves the surface index as the `ui://fathom/surface-index` resource, and `session_info`'s tool definition carries the `_meta.ui.resourceUri` link (verified live in `tools/list`).
  - In source the two are merged deliberately: `get_info` inserts the Apps advertisement into the builder's extensions map rather than replacing it, so the tasks entry survives.
- **Cite:** [MCP — Extensions overview](https://modelcontextprotocol.io/extensions/overview)
- **What you enter:**

```json
"extensions": { "io.modelcontextprotocol/tasks": {}, "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } }
```

### logging

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server emits no `notifications/message`; diagnostics go to stderr, stdout carries protocol only (`crates/fathom-mcp/src/stdio.rs`).
  - Logging is also deprecated in the 2026-07-28 era.
  - Nothing to declare.
- **Cite:** [MCP — Logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging)
- **What you enter** (fathom enters nothing):

```json
"logging": {}
```

### prompts

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server defines no prompts: live `prompts/list` returns `method not found` (-32601), and the handler implements no prompt surface.
  - Its guidance to callers belongs in `instructions` (§1), not in prompt templates it does not have.
- **Cite:** [MCP — Prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts)
- **What you enter** (fathom enters nothing):

```json
"prompts": { "listChanged": false }
```

### resources

- **Current:** declared `{}`
- **Recommended:** keep `{}`
- **Why:**
  - Backed: `list_resources` returns exactly one resource (the Apps surface index, `ui://fathom/surface-index`) and `read_resource` renders it from a live registry snapshot; any other URI is a typed refusal (`unknown resource`, `crates/fathom-mcp/src/server.rs`).
  - No `subscribe` — no resource-update notifications exist.
  - No `listChanged` — the list is one static entry per launch; both flags correctly absent.
  - Note the asymmetry a client will meet: `resources/templates/list` returns `method not found` — templates are not part of the declared `{}` surface, and the declaration does not claim them.
- **Cite:** [MCP — Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources)
- **What you enter:**

```json
"resources": {}
```

### tools

- **Current:** declared `{}`
- **Recommended:** keep `{}`
- **Why:**
  - Backed: the launched profile's catalog is served from the registry (`list_tools` maps every descriptor of the launched profile, including its unavailable tools — SPEC §4 posture, `crates/fathom-mcp/src/server.rs`).
  - No `listChanged` — the tool list cannot change within a launch; it changes only by relaunching under another profile, so the flag's absence is accurate.
- **Cite:** [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter:**

```json
"tools": {}
```

## 3. Per-tool annotations

- **Source:** live `tools/list` against the installed server.
  - Default `core` launch (the doc's profile of record): **15 tools**.
  - Supplementary `--profile full` launch: **272 tools** across 45 provider families (the full catalog; `session_info` there reports `tools_total: 272`, `tools_available: 271`).
- **Correction of the rollout's working assumption:** fathom does **not** leave annotations unset.
  - Every tool carries three of the four hints explicitly; `idempotentHint` is the only one never set.
  - In source, `descriptor_to_tool` (`crates/fathom-mcp/src/server.rs`) builds one `ToolAnnotations::from_raw(None, Some(class == Read), Some(false), None, Some(false))` for every tool — title unset, readOnly from the tool's policy class, destructive F, idempotent unset, openWorld F.
  - Verified live across all 272 full-catalog tools: exactly two annotation objects exist — the read profile (141 tools) and the non-read profile (131 tools).
- **The estate's richer facts ride elsewhere:** each tool's `_meta.fathom` carries `class` (`read` / `observe` / `execute`), `provider`, and `availability` — the baseline's estate fields, relocated because rmcp's `ToolAnnotations` is a closed type (module docs, `crates/fathom-mcp/src/server.rs`).
- **Cite:** [MCP — Tools (annotations)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter — the read profile (current, all read-class tools):**

```json
"annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
```

- **What you enter — the non-read profile (current, all observe- and execute-class tools):**

```json
"annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
```

- **What you enter — the recommended read profile** (§6 gap 2: the same values, with `idempotentHint` stated instead of left to the default):

```json
"annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
```

- **What you enter — the recommended destructive-write profile** (§6 gap 3; does not exist in source yet):

```json
"annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false }
```

- **What each hint means** (spec wording, [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)):
  - **`readOnlyHint`** — if true, the tool does not modify its environment.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`destructiveHint`** — if true, the tool may perform destructive updates to its environment; if false, the tool performs only additive updates.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`idempotentHint`** — if true, calling the tool repeatedly with the same arguments will have no additional effect on its environment.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`openWorldHint`** — if true, the tool may interact with an "open world" of external entities; if false, the tool's domain of interaction is closed.
    - The schema's own example: the world of a web search tool is open, whereas that of a memory tool is not.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **Standing caveat (the schema's own note):** all annotation properties are *hints* — they are not guaranteed to faithfully describe tool behaviour, and clients should never make tool-use decisions based on annotations received from untrusted servers.
    - Cite: [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

### The default profile's 15 tools (the doc's surface of record)

- **Reading the table:** current values are the live values; `unset → F` is the spec default for the never-set `idempotentHint`.
- **Class** is the `_meta.fathom.class` value — fathom's own policy class, which is what drives the current readOnly value.

| Tool | Class | readOnly | destructive | idempotent | openWorld | Justification |
|---|---|---|---|---|---|---|
| session_info | read | T | F | unset → F | F | Server identity, catalog digest, and tool availability; a pure read of registry state. Keep; add idempotent T per the recommended read profile. |
| compare_artifacts | read | T | F | unset → F | F | Compare two artifacts: identity, sizes, and byte equality. Pure read. Keep. |
| scan_gguf_artifact | read | T | F | unset → F | F | GGUF intake gate over one artefact; "static analysis only, the artefact is never loaded". Pure read. Keep. |
| scan_model_artifact | read | T | F | unset → F | F | Model-artefact intake gate; static analysis only. Pure read. Keep. |
| scan_serve_verdict | read | T | F | unset → F | F | Classifies one serve-verdict artefact VALID/INVALID and returns it by reference plus its sha256. Pure read. Keep. |
| intake_verify_declaration | read | T | F | unset → F | F | Verifies a declaration against the filesystem "without screening": present / hash-ok / mismatch / missing per item. Pure read. Keep. |
| verify_evidence_bundle | read | T | F | unset → F | F | Verifies a bundle's digest and re-hashes its subjects. Pure read. Keep. |
| verify_reconstruction_proof | read | T | F | unset → F | F | Re-checks a stored or inline proof; "computed fresh on every call". Pure read. Keep. |
| export_evidence_bundle | read | T | F | unset → F | F | Packages caller-supplied evidence envelopes into a digest-sealed bundle returned to the caller; nothing in its contract writes server state. Keep — but see the audit note below: it is one of the read-class tools whose description must be re-checked if its packaging ever lands on disk. |
| build_reconstruction_obligation_ledger | read | **T → F** | F | unset → F | F | Its result is "stored as a verifiable proof" — the tool writes server state (the proof store that `verify_reconstruction_proof` reads and `delete_reconstruction_proof` deletes). A tool that stores does modify its environment, so readOnly T misstates it. Fix by re-annotating (or reclassifying) this tool; see §6 gap 3. |
| intake_declare | read | **T → F** | F | unset → F | F | The declaration "is written to `out` or to the server state's content-addressed declaration store" — a write by its own description, under a readOnly T annotation. Same fix class as the ledger tool; see §6 gap 3. |
| delete_reconstruction_proof | execute | F | **F → T** | unset → F | F | "Delete one stored reconstruction proof" — the clearest destructive write on the surface, annotated non-destructive. Idempotent stays F: a repeat call finds no proof and refuses, and that refusal is information. See §6 gap 3. |
| intake_preflight | execute | F | F | unset → F | F | Provisions and verifies the intake sandbox (host primitives, user namespaces, locked tool closure). It changes host state but deletes/overwrites nothing of the caller's; additive provisioning, so destructive F is honest. Keep. |
| intake_screen | execute | F | F | unset → F | F | Runs the screening pipeline: sandboxed listing plus budgeted extraction into quarantine, run record retained under the server state dir. Writes are additive (quarantine + run record); not idempotent — each run is a new run record. Keep. |
| spec_record | execute | F | F | unset → F | F | Mixed verb: `write` creates a spec document under `output_dir`; `validate` and `diff` are pure reads. Per-tool hints cannot split per-operation; readOnly F is the honest whole-tool value, and destructive F stands because `write` creates a new document rather than overwriting stored data. Keep, with the split noted. |

- **openWorld F is correct for all 15 — and for the full catalog:** every tool's domain is the configured target roots, the server state dir, and retained artefacts — a closed world, even for the `web` and `browser` provider families, whose inputs are captured artefacts and configured targets, not live external entities.
- **Availability is not an annotation:** all 15 default-profile tools report `availability: available` live. In the full catalog exactly one tool is not available — `list_open_programs` (ghidra family), `not_implemented` by design (SPEC §4: fathom is stateless per call and holds no open-program session); it is listed deliberately and refuses at call time.

### Full-catalog annex — the other profiles' 272 tools, grouped by provider family

- **Why grouped:** the annotation profile is uniform per policy class across the whole catalog (verified live: two annotation objects over 272 tools), so per-family rows with class splits carry every tool's current values exactly; bespoke per-tool prose would repeat the same three profiles 272 times.
- **Current values for every row:** read-class tools carry the read profile (T / F / unset → F / F); observe- and execute-class tools carry the non-read profile (F / F / unset → F / F).
- **Recommended profiles by class (the §6 gap-2/3 work, sketched per family, not 272 bespoke rows):**
  - **read** (141 tools): the recommended read profile above — same values, `idempotentHint` stated T. Exception pattern: any read-class tool whose description says it stores, writes, or packages to disk joins the ledger/declare fix class (readOnly F) — the two core instances are named in the table above; the family audit that finds the rest is gap 3's work.
  - **observe** (61 tools): F / F / F / F, stated explicitly. Observe tools run engines or capture processes against targets and produce exports/evidence — they modify their environment, so readOnly F is honest; their writes are additive evidence, so destructive F stands.
  - **execute** (70 tools): F / F / F / F as the base, with destructive T reserved for delete/overwrite verbs within the family (the pattern `delete_reconstruction_proof` proves in core) — each family's execute set is audited for such verbs under gap 3.

| Provider family | Tools | read / observe / execute | Notes |
|---|---|---|---|
| ghidra | 121 | 70 / 0 / 51 | The catalog's centre of mass; includes the one `not_implemented` tool, `list_open_programs`. |
| game | 17 | 2 / 15 / 0 | Observe-heavy engine census family. |
| core | 14 | 11 / 0 / 3 | The default profile's core family (plus `spec_record`, provider `spec`, below). |
| unity | 11 | 2 / 9 / 0 | |
| unreal | 9 | 6 / 3 / 0 | |
| rpgmaker | 9 | 1 / 4 / 4 | |
| video | 9 | 4 / 4 / 1 | |
| android | 7 | 1 / 3 / 3 | |
| web | 6 | 2 / 2 / 2 | openWorld F stands: inputs are captures and configured targets. |
| archive | 5 | 3 / 2 / 0 | |
| art | 5 | 3 / 0 / 2 | |
| javascript | 4 | 4 / 0 / 0 | |
| audio | 3 | 2 / 1 / 0 | |
| firmware | 3 | 2 / 1 / 0 | |
| ghidra-il2cpp | 3 | 2 / 0 / 1 | |
| mesh | 3 | 3 / 0 / 0 | |
| renpy | 3 | 1 / 2 / 0 | |
| system4 | 3 | 3 / 0 / 0 | |
| apple | 2 | 2 / 0 / 0 | |
| asar | 2 | 1 / 1 / 0 | |
| cri | 2 | 1 / 1 / 0 | |
| cubism | 2 | 0 / 2 / 0 | |
| dialogue | 2 | 0 / 2 / 0 | |
| fmod | 2 | 1 / 1 / 0 | |
| gamemaker | 2 | 1 / 1 / 0 | |
| godot | 2 | 1 / 1 / 0 | |
| kirikiri | 2 | 1 / 1 / 0 | |
| native-layout | 2 | 2 / 0 / 0 | |
| aotopsy | 1 | 0 / 1 / 0 | |
| artifact | 1 | 1 / 0 / 0 | |
| beam | 1 | 1 / 0 / 0 | |
| blender | 1 | 0 / 0 / 1 | |
| blutter | 1 | 0 / 1 / 0 | |
| browser | 1 | 0 / 1 / 0 | |
| evm | 1 | 1 / 0 / 0 | |
| fyrox | 1 | 1 / 0 / 0 | |
| gpu | 1 | 1 / 0 / 0 | |
| jadart | 1 | 0 / 1 / 0 | |
| local | 1 | 1 / 0 / 0 | |
| managed | 1 | 1 / 0 / 0 | |
| pe | 1 | 1 / 0 / 0 | |
| process | 1 | 0 / 0 / 1 | The process-capture verb; execute class, allow-list gated. |
| python | 1 | 1 / 0 / 0 | |
| spec | 1 | 0 / 0 / 1 | `spec_record` — in the default profile's 15 (table above). |
| ui | 1 | 0 / 1 / 0 | |

- **Annex totals:** 272 tools = 141 read + 61 observe + 70 execute; 271 available + 1 `not_implemented` by design.

## 4. Completions candidates

- **Verdict: none — plainly, with the evidence.**
- **Why:**
  - Completions attach to prompt arguments and resource-template variables.
  - Live probes of the installed server return `method not found` (-32601) for both `prompts/list` and `resources/templates/list`.
  - The single resource is a fixed URI (`ui://fathom/surface-index`) with no template variables.
  - There is no argument surface a `completion/complete` handler could serve, so the `completions` capability stays undeclared (§2).
- **The near-misses worth recording — all tool arguments, so none qualifies:**
  - The launched **tool profile** (`core`, `full`, or a pack list such as `games,media`) is chosen from a server-held set — but it is a launch flag (`--profile` / `FATHOM_TOOL_PROFILE` / config `tool_profile`), not a prompt argument or template variable.
  - Tool arguments chosen from server-held sets abound: `spec_record`'s `operation` (already a schema `enum`: `write` / `validate` / `diff`), proof ids and declaration paths under the target roots, provider names in catalog-facing calls.
    - Completions do not apply to tool arguments — only to prompt arguments and resource-template variables.
    - The enum case is already served better by the input schema itself.
  - If fathom ever grows prompts (e.g. an "intake" prompt taking a pack or target argument), that argument becomes the first real candidate, completing from the profile pack list and the configured target roots.
  - Until then: nothing to build.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (the exchange shape, for when a surface exists — fathom serves none today):

```json
→ { "method": "completion/complete",
    "params": {
      "ref": { "type": "ref/prompt", "name": "recall" },
      "argument": { "name": "note", "value": "dec" } } }

← { "result": { "completion": {
      "values": ["decisions.md", "december-walk.md"],
      "total": 2, "hasMore": false } } }
```

## 5. Structured-output candidates

- **The finding inverts the usual gap:**
  - Every tool already returns `structuredContent` on success — all 15 of the default profile, and by construction all 272 of the catalog.
  - None declares an `outputSchema` (verified live: 0 of 15 and 0 of 272 tools carry one).
- **In source:** `run_call` (`crates/fathom-mcp/src/server.rs`) sets `structured_content = Some(value)` on every success, alongside the compact value as the text block.
  - Failures stay `isError` results carrying the canonical error envelope as text, with no structured content — by design, and correctly so.
- **Recommendation:** declare `outputSchema` — the emission already exists; the declaration is what lets clients validate and consume the payload as data.
- **Cite:** [MCP — Tools (`outputSchema` / `structuredContent`)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

- **Candidate 1 — session_info** (the first call every client makes; shape observed live in full)
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "product": { "type": "string" }, "version": { "type": "string" }, "source_revision": { "type": "string" }, "tool_profile": { "type": "string" }, "catalog_digest": { "type": "string" }, "tools_total": { "type": "integer" }, "tools_available": { "type": "integer" }, "target_roots": { "type": "integer" }, "allow_tools": { "type": "array", "items": { "type": "string" } }, "state_dir": { "type": "string" }, "tools": { "type": "array", "items": { "type": "object" } } }, "required": ["product", "version", "catalog_digest", "tools_total", "tools_available", "tool_profile"] }
```

- **Candidate 2 — scan_serve_verdict / scan_gguf_artifact / scan_model_artifact** (the intake gates; their verdicts are consumed programmatically by other lanes)
  - Verdict-first envelope; per-gate detail fields to be pinned from the handlers' return values at implementation time.
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "verdict": { "type": "string" }, "sha256": { "type": "string" }, "target": { "type": "string" } }, "required": ["verdict"] }
```

- **Candidate 3 — intake_verify_declaration** (a per-item table callers diff against the declaration)
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "items": { "type": "array", "items": { "type": "object", "properties": { "path": { "type": "string" }, "status": { "enum": ["present", "hash-ok", "mismatch", "missing"] } } } } } }
```

- **Candidate 4 — compare_artifacts** (the smallest stable shape on the surface: identity, sizes, byte equality)
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "equal": { "type": "boolean" }, "a": { "type": "object" }, "b": { "type": "object" } }, "required": ["equal"] }
```

- **Candidate 5 — verify_reconstruction_proof** (per-claim outcomes plus an aggregate verdict; the receipt other lanes cite)
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "verdict": { "type": "string" }, "claims": { "type": "array", "items": { "type": "object" } } }, "required": ["verdict"] }
```

- **The remaining tools:**
  - Follow the same pattern at lower urgency — declare once each shape is pinned from its handler's return value.
  - The catalog-scale reads (ghidra census/dossier family) carry the largest, least stable shapes; they are the last to pin, not the first.
- **What stays text: error results, deliberately.**
  - A refusal is a sentence with a name (`access_denied`, `invalid_request`, the `SCREEN_*` verdicts).
  - Forcing it into a schema would spend the fleet's schema budget where no client needs machine shape.
  - The `isError` flag already carries the machine-readable part.

## 6. Gaps summary — the backlog this doc creates, ordered by value

- **1. No `instructions`.**
  - The highest-leverage gap: every client session currently meets fathom as a bare, profile-shaped tool list, and the non-obvious rules (profile-shaped surface, allow-list gating of observe/execute, target-root confinement, server-computed digests, refusal semantics) are exactly what the field exists to carry.
  - Without it, a caller cannot know from the server itself that the four execute-class tools in the default profile will refuse under the default config.
  - Fix: set the §1 string in `get_info`. One string, no surface change.
- **2. `outputSchema` declared on 0 of 272 tools while all 272 already return `structuredContent`.**
  - The payload discipline exists; the declaration doesn't.
  - Fix: pin each tool's return shape and declare it, `session_info` and the intake-gate verdicts first (§5).
  - Pure declaration work against an existing behaviour.
- **3. The single class-derived annotation profile misstates the tools that don't fit it.**
  - Three named instances in the default profile alone: `build_reconstruction_obligation_ledger` and `intake_declare` are annotated readOnly T while their own descriptions say they store/write; `delete_reconstruction_proof` deletes while annotated destructive F.
  - Root cause: annotations are derived from the policy class alone in `descriptor_to_tool`, so a storing tool classed `read` inherits a false hint, and no execute-class tool can carry destructive T.
  - Fix: per-tool annotation overrides in `descriptor_to_tool` (the three corrections in §3 first), then a catalog audit of read-class descriptions for store/write/package verbs and of execute-class verbs for delete/overwrite, family by family per the §3 annex.
  - Also under this gap: `idempotentHint` is never set anywhere — state it explicitly per class profile (§3) instead of leaving clients to the spec default.
- **Everything else probed needs no work:**
  - The capability declarations, including both extensions (tasks and the Apps UI extension are both backed in code)
  - The resources surface (one App resource, honestly declared)
  - The absence of prompts, completions, and logging
  - openWorld F across the catalog
  - The `not_implemented` listing of `list_open_programs` — deliberate SPEC §4 posture, not a gap
