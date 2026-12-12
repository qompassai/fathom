# AGENTS.md — fathom

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Qompass AI -->

Working rules for agents in this repository. `SPEC.md` is the
design contract; this file is the operating discipline.

Session start: read this file, then `SPEC.md`, then
`.ai/memory/current.md` (state).

## Non-negotiables

- Tiger Style Rust: safety > performance > developer experience;
  explicit contracts; bounded work; no hidden behavior.
  Assertions on invariants; errors are values (`FathomError`), never
  panics across a tool boundary.
- `#![forbid(unsafe_code)]` in every crate. There is no FFI in
  this codebase; engines (Ghidra) are driven as child processes.
- Alphabetical order everywhere it can apply: modules, files,
  functions, constants, enum variants, tool names, dependency
  lists. Dependency order wins only where the language requires.
- Evidence honesty: a result states what was observed, derived,
  inferred, and not examined. A scaffolded capability returns
  `capability_unavailable` with `not_implemented` — never a
  fabricated empty success. Faking coverage is the one
  unforgivable failure mode.
- ~50/50 validation/adversarial tests. Adversarial cases think
  like an attacker: path escapes, malformed formats, oversized
  inputs, poisoned archives, mid-run target mutation.

## Process

- Test and validate in this tree; gates are `cargo test`,
  `cargo clippy --all-targets -- -D warnings`, `cargo fmt
  --check`, the IDE gate (headless nvim with the live diver
  config), `nix build`, `nix flake check`, and `mdbook build`.
- Commits are local until Owner authorizes a push. Stage explicit
  pathspecs; run `git diff --cached --stat` before every commit;
  never sweep foreign changes.
- Findings and decisions go to `.ai/memory/` (inbox first,
  promote when validated).

## Quick facts

- Rust workspace, edition 2024, toolchain pinned in
  `rust-toolchain.toml` (nightly-2026-09-25 via fenix in the
  flake).
- MCP server (stdio + streamable HTTP) and signed A2A card over
  one tool registry in `fathom-core`; providers never bypass the
  policy engine.
- Native deep analysis drives Ghidra headless as a child process
  with a bundled Java export script; nothing is linked against
  Ghidra.
- All analysis state lives under the configured state dir; target
  paths must canonicalize under a configured target root.
