# fathom-intake — fathom's corpus-screening intake module

The screening front door for held corpus items, folded into
fathom as a module by Owner ruling (Matt, 2026-12-09). Before
the fold this code was the standalone corpus-screen tranche-1
build (`~/workspace/corpus-screen-20261209/build/`; programme
design of record: `~/workspace/corpus-screen-20261209/DESIGN.md`).
The module route follows the estate's jibe pattern — a
capability becomes a module inside an existing member rather
than a new fleet member — so no separate product name is
adopted: the module is fathom's, its tools are fathom tools
(`intake_declare`, `intake_verify_declaration`, `intake_screen`,
`intake_preflight` in the core profile), and its by-hand
surface is the `fathom-intake` binary in this crate.

## What this is

- **Stage 0 — declaration.** No run exists outside an
  operator-authored corpus declaration (`corpus-declaration/1`:
  path + sha256 per item, provenance, named consumer).
  `declare` builds one over a directory only after two
  independent enumerations of the root agree.
- **Stage 1 — intake.** Hash verification against the
  declaration (a mismatch is a whole-item refusal), real type
  from content (never the name), hard-excluded model
  repositories blocked by name/origin *before* any scan, model
  files scanned by the gates of record (gguf-radar for GGUF,
  model-gate for other model artefacts; exit-code law 0 clean /
  2 suspicious-or-malicious / 1 error, and every non-answer is
  fail-closed).
- **Stage 2 — static screening.** The filename injection
  screen (instruction-shaped names are findings, never
  instructions), ZIP central-directory census in-process, and —
  for every container class — listing and budgeted extraction
  **only inside the sandbox**: bubblewrap (`--unshare-all`,
  corpus read-only, scrubbed env, no network) inside a
  systemd-user scope with cgroup bounds, tools exclusively
  from a locked Nix closure realised offline with
  `sandbox-fallback false` pinned on every invocation. There
  is no code path that degrades to unsandboxed execution;
  preflight failure is a named refusal.

Verdicts are evidence envelopes (code / category / message /
remediation / details) in the `SCREEN_*` namespace —
malware/integrity screening verdicts for the declared use,
disjoint from any content-determination vocabulary. The
declaration format and record-type strings are formats of
record and keep their original names across the fold.
Promotion and consumer handoff are tranche 2.

## Usage

By hand (this crate's binary, over the same code paths as the
tools):

```
fathom-intake declare --root DIR --out FILE [--origin-class CLASS] [--origin-name TEXT] [--consumer TEXT]
fathom-intake verify-declaration FILE
fathom-intake screen --declaration FILE [--state-dir DIR] [--closure-flake-dir DIR] [--config FILE] [--password-entry NAME]...
fathom-intake preflight
fathom-intake cue --line N | --slug SLUG [--manifest FILE] [--spool DIR] [--config FILE]
```

Exit codes: 0 = every item cleared · 1 = at least one HELD ·
2 = at least one BLOCKED or REFUSED, or the run itself refused.

## Translation cue (`fathom-translation-cue/1`)

`fathom-intake cue` is an extraction run's closing act: it
re-reads the extraction manifest of record, gates the named
line (status OK + extract_rc 0, the §3 sentence CLEARED of
record, the placed tree present), fingerprints the placed
tree with fathom-native's `engine_fingerprint`, and writes
one cue file per manifest line into the ardor cue spool —
write-temp-then-rename, idempotent (an identical re-emission
returns `already_emitted` with the file untouched; a
differing cue at the same name is a `CUE_CONFLICT` refusal,
never an overwrite). Refusals are `CUE_*` evidence envelopes
and exit 2. Manifest and spool locations are the intake
config keys `cue_manifest_path` / `cue_spool_dir` (env
`FATHOM_INTAKE_CUE_MANIFEST_PATH` /
`FATHOM_INTAKE_CUE_SPOOL_DIR`); defaults are
`$XDG_DATA_HOME/ntranch-game-re/manifest.jsonl` and
`$XDG_DATA_HOME/ardor/translation-cues/`. The library surface
is `fathom_intake::cue`; the MCP surface is fathom-cli's
`intake_cue_translation` tool over the same code.

## Sealed archives (password supply, 2026-12-19)

A password-encrypted archive is unexaminable by construction,
and the pipeline still never guesses, generates, or widens a
password search. What changed (Owner commission 2026-12-19,
decision walk D17c) is that a screen run may be *supplied*
passwords of record: `intake_screen`'s
`archive_password_entries` (CLI `--password-entry NAME`,
repeatable) names `pass` entries — names only. Each name is
resolved once on the host via `pass show` (config key
`pass_path`), under a bounded deadline; an unresolvable name
refuses the whole run before anything runs
(`ARCHIVE_PASSWORD_SOURCE_UNAVAILABLE`). Values are held in
memory, staged on a tmpfs file (`/dev/shm`, mode 0600, removed
when the run ends), bound read-only into the sandbox at
`/key/password.txt`, and fed to the openers on **stdin** —
never in argv, an environment variable, a log, or the run
record (the record names the entries supplied and tried).

Flow: the passwordless listing/attempt runs first, unchanged.
An encrypted-class failure (header-sealed container) retries
the listing per candidate; a member-sealed level defers its
refusal to per-candidate extraction attempts (the listing
opener first, then the rest in supplied order). A candidate
that opens a level is of record (`ARCHIVE_PASSWORD_ACCEPTED`,
level `password: {entry, attempts, phase}`); exhaustion is
`ARCHIVE_PASSWORD_REJECTED` — fail-closed, the supplied set
is the whole attempt space. An opened level then passes
through every ordinary check (census cross-check, filename
screen, model gates, recursion) exactly as an unsealed one.
Without the supply, behaviour is byte-for-byte the
pre-capability pipeline. The distributor-standard source set
of record is `distributors/kimochi`, `distributors/otomi-games`,
`distributors/ryuugames`.

Configuration: flags > `FATHOM_INTAKE_*` env > flat
`key = value` file at
`$XDG_CONFIG_HOME/fathom-intake/config.toml` > defaults.
State (run records, quarantine) lives under
`$XDG_DATA_HOME/fathom-intake/` (XDG, rootless). The
tool-closure flake is `flake.nix` in this crate directory; at
install time it lives at `/opt/fathom/config/closure` (the
config default). Through the MCP tools, state and the closure
come from the fathom server's own configuration (the server
state dir's `intake/` subtree and the `intake_closure_dir`
config key).

## Acceptance battery

`tools/gate_run.sh` (run on primo, broker-wrapped) builds the
module binary from the workspace, runs the crate's full test
suite, generates the fixture set, and drives the acceptance
checks in `tools/gate_driver.py` against the built binary.

## Named deviation (carried from the standalone build)

`bsdtar` (libarchive) is not in the tranche-1 closure: no T1
script invokes it (7zz lists and peels every T1 container
class), and on the reference host its store output was the one
closure member not realised — realising it would first require
re-realising the GC'd stdenv bootstrap chain. It rejoins the
closure when that chain is provisioned.

The opener itself changed on 2026-12-11 (archive cure): the
closure carried `pkgs.p7zip`, whose build cannot open RAR5
archives and whose codec set predates the 7z ARM64 BCJ filter;
it now carries upstream 7-Zip (`pkgs._7zz`, binary `7zz`),
which opens and decodes both, and renders member names as
UTF-8 regardless of locale. The sandbox additionally pins
`LC_ALL=C.UTF-8` so no in-sandbox tool lossy-substitutes
non-ASCII member names.

## Known tranche-1 limits (honest labels, per the design)

- ONNX and other weakly-signable formats are not
  content-sniffed; they verdict HELD as TYPE_UNKNOWN rather
  than guess.
- ~~Non-ZIP encrypted containers are refused as unexaminable at
  the container level (ZIP encrypted members are refused by
  name from the central directory).~~ Superseded 2026-12-19
  by the sealed-archive capability above: encrypted containers
  and members are refused as unexaminable **when no password
  supply is given**; with a supply, they are attempted per
  candidate and clear or hold on the ordinary checks.
- Tar symlink members are caught by the listing when the
  listing tool reports them, and otherwise by the
  listing/extraction census cross-check — either way the item
  is HELD, never clean.
- Static screening cannot clear packed/self-decrypting native
  code or environment-keyed behaviour; that is the dynamic
  tranche's job, and tranche-1 verdicts say only what the
  static core actually examined.
