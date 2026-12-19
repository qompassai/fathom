# Fathom tool evals — format spec (`fathom-evals/1`)

Owner commission 2026-12-19 14:53 PT: thorough evals with references for
the fathom MCP server itself (322 tools at 0.9.9). This suite is
tool-level: it grades the server's tools over the MCP wire against
hash-pinned reference fixtures. It is distinct from the skill-evals
programme (`skill-evals/1`), which grades skills. Shape is
NVIDIA-comparable (id, task, ground truth, expected behaviors) adapted
to tools: the "task" is an MCP call sequence, and grading is mechanical
wherever the tool is deterministic.

The suite lives in the fathom repo under `evals/`, versioned with the
code. Ground truths are baselined on a named fathom version; when a
fathom change alters a tool's contract, only that tool's evals are
re-baselined and the version note moves.

## Layout

```
evals/
  FORMAT.md               # this spec (copy; canonical text also in the programme record)
  INDEX.json              # generated coverage index (runner census mode)
  suites/
    core.json             # one suite file per provider pack
    games.json
    ghidra.json  managed.json  media.json  observe.json
    web.json  js.json  apple.json  art.json
  references/
    MANIFEST.json         # fixture id -> {path, sha256, bytes, generator, description}
    files/<fixture-id>/…  # fixture payloads (a fixture is a dir, possibly one file)
    gen/*.py              # deterministic generators; regenerating reproduces MANIFEST hashes
  expected/<eval-id>.json # recorded expected outputs for `exact` grading
  runner/run_evals.py     # the runner (stdlib-only Python)
  results/                # run reports: <date>-<fathom-version>-<suite>.json
```

## Wire facts the runner is built on (live-verified 2026-12-19)

- fathom 0.9.9 speaks only the modern stateless era, protocol
  `2026-07-28`. There is no `initialize` handshake: every request
  carries `_meta` with `io.modelcontextprotocol/protocolVersion`,
  `io.modelcontextprotocol/clientCapabilities`,
  `io.modelcontextprotocol/clientInfo`. Server identity comes from
  `server/discover`; `ping` returns `{}`.
- Always launch with an explicit `--profile`: primo's live config sets
  `tool_profile = "full"`, so a bare `fathom serve` silently serves
  all 322 tools regardless of the help text.
- The runner sandboxes every eval: fresh `XDG_CONFIG_HOME`,
  `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME` per eval, so
  server state (proofs, declarations, spools) is exactly what the
  eval's own `setup` + `calls` create — never residue from a prior eval.
- HTTP mode (`fathom serve --http`) binds the config `http_bind`
  (live: `127.0.0.1:8731`); the sandbox config writes its own loopback
  bind. HTTP is used for the task-capable set; stdio otherwise.

## Eval object

Each suite file is `{"suite": <pack>, "format": "fathom-evals/1",
"baseline": {"fathom": "0.9.9", "recorded": "2026-12-19"},
"evals": [ … ]}`. One eval object:

| field | rule |
|---|---|
| `id` | `<tool>__<slug>`; adversarial evals use slug prefix `adv-`. Globally unique across all suites. |
| `tool` | The tool under grade (for sequences, the final/primary tool). |
| `pack` | Provider pack the tool belongs to (`core`, `games`, …). |
| `kind` | `"positive"` or `"adversarial"`. |
| `adversarial_class` | null for positives; one of `malformed`, `missing-file`, `wrong-format`, `oversized`, `tampered`, `policy` for adversarial. |
| `profile` | Launch profile for this eval (usually the pack union `core,<pack>`; `core` for core tools). |
| `transport` | `"stdio"` (default) or `"http"` (task-capable set). |
| `setup` | Optional list of calls run before the graded calls, in the same sandbox (state seeding, lifecycle steps). Each: `{"tool": …, "arguments": {…}}`. Setup failures fail the eval as ERROR. |
| `calls` | The graded call sequence, same shape. Usually one call. All calls' results are captured; assertions address them by index (`$calls[0]`, `$calls[-1]` = last). |
| `fixtures` | Fixture ids from `references/MANIFEST.json` used by this eval. `[]` if none. |
| `ground_truth` | One prose paragraph: what correct behavior is, anchored in the handler's contract (doc + code), with the specific fields/values that carry it. Never generic. |
| `expected_behavior` | 3–6 atomic, individually checkable bullets. Adversarial evals include at least one "does NOT…" bullet (does not fabricate, does not crash, does not write outside the sandbox). |
| `grading` | See below. |
| `baseline` | `{"fathom": "0.9.9", "recorded": "YYYY-MM-DD"}` — the build the ground truth was recorded against. |
| `notes` | Optional: known-defect references (e.g. "exposes CORE-F1"), environment needs, exemption rationale cross-refs. |

### Argument templating

Argument strings may contain placeholders the runner substitutes
before sending:

- `@ref:<fixture-id>/<relpath>` — absolute path of a file inside the
  staged fixture (fixtures are copied into the eval sandbox first).
- `@ref:<fixture-id>` — the fixture dir itself.
- `@state:<relpath>` — a path inside the eval's sandbox state area
  (for outputs the tool writes: proofs, spec files, extractions).
- `@work:<relpath>` — a path inside the eval's scratch output area.

No eval may reference a path outside its sandbox and the staged
fixtures. Evals that need a pre-existing server-side artefact (e.g. a
retained export) create it via `setup` calls or a `setup_files` list
of `{from: "@ref:…", to: "@state:…"}` copies the runner performs
before launch.

## Grading

`grading.class` is one of:

- **`exact`** — the graded call's structured output, after
  normalization, must equal `expected/<eval-id>.json` (canonical JSON
  comparison). For D1 tools.
- **`fields`** — `assertions` are evaluated against the result
  envelope. Assertion: `{"path": "$calls[-1].structured.<…>", "op": …,
  "value": …}`. Paths root at `$calls[i]` = `{isError, structured,
  content_text, error}` for that call, or `$files` for staged-file
  checks. Ops: `eq`, `ne`, `contains`, `matches` (regex), `gte`,
  `lte`, `exists`, `absent`, `len_eq`, `file_exists`,
  `file_sha256` (path is a `$files`-rooted staged path).
- **`error`** — adversarial default. Asserts: the graded call fails
  (isError or protocol error), `error_matches` (regex over the error
  text) names the right cause class, and the server passes a liveness
  probe (`server/discover`) on the same connection afterwards. A dead
  server is verdict `FAIL-CRASH`, a defect finding — never a pass.
- **`judgement`** — prose-output tools only; the report carries the
  raw output for a human/reviewer grade and the runner verdict is
  `UNGRADED`. Pilot target: zero judgement evals (every pilot tool is
  D1/D2).

`grading.normalize` lists scrub rules applied before comparison:
`{"path": "$calls[-1].structured.duration_ms", "scrub": true}` deletes
the field; `{"path": …, "replace": "<ABS>"}` substitutes a placeholder
(for absolute sandbox paths, producer identities, timestamps — the
volatile fields each tool's spec sheet names). Nothing may be
normalized that the ground truth asserts on.

**Twin-run rule:** evals whose spec-sheet class is D1 are run twice
(`--repeat 2`) in fresh sandboxes during tranche gating; normalized
outputs must be byte-identical across runs or the verdict is
`UNSTABLE` — a determinism finding against the tool, reported, not
silenced by widening normalization.

Verdicts: `PASS`, `FAIL` (assertions unmet), `FAIL-CRASH` (server
died), `UNSTABLE` (twin-run divergence), `ERROR` (runner/setup
failure — the eval itself is broken and goes back for rework),
`UNGRADED` (judgement class only). A FAIL that traces to the tool
contradicting its own contract is reported as a **tool finding**; the
eval stays as written (it encodes the contract) and the suite index
marks the tool `failing` until a fathom fix re-baselines it.

## Fixtures

- Every fixture is in `MANIFEST.json`: `{id, path, sha256, bytes,
  generator, description}`. For directory fixtures, `sha256` is over
  the sorted per-file hash list (the manifest carries the per-file
  map).
- Fixtures are small (target ≤ 256 KiB each; exceptions named in the
  manifest with a reason) and deterministic: generators pin every
  timestamp, ordering, and seed. `gen/` scripts regenerate the fixture
  tree; the runner's `fixtures verify` mode regenerates into a temp
  dir and compares hashes — drift fails the run before any eval
  executes.
- Harvested fixtures (e.g. a real UnityFS bundle from fathom's own
  test assets) carry `generator: "harvested: <repo path>@<commit>"`
  and are copied, never regenerated; their hash is pinned the same
  way.

## Coverage index

`INDEX.json` is generated by `run_evals.py census` from the live
binary's `tools/list` (per profile; `_meta.fathom` supplies pack,
class, availability) merged with suite contents and the latest run
results: every tool → `{pack, class, availability, evals: [ids],
status: passing|failing|uncovered|exempt, exempt?: {reason,
contract_eval}}`. The suite is complete only when census shows zero
`uncovered` and every `not_implemented` or environment-bound tool is
`exempt` with a contract-level eval in place. Environment-bound tools
(e.g. ones that run a host nix build, or depend on an external
CLI being provisioned) get contract evals — refusal paths, argument
validation, branch recording — plus the exemption note; they are
never silently skipped.

## Re-baselining

When a fathom landing changes a tool's contract (e.g. refinement
FR-01 payload documents, FR-05 task handles): re-run the full suite;
for each newly-failing eval, decide — tool regression (finding; eval
stands) or intended contract change (re-record `expected/` +
assertions from the new build, bump that eval's `baseline.fathom`,
note the change in the tranche report). Suite-wide re-baselining
without per-tool notes is prohibited.
