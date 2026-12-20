//! fathom-intake — fathom's corpus-screening intake module.
//!
//! The corpus-screening pipeline (programme design of record:
//! `~/workspace/corpus-screen-20261209/DESIGN.md`), folded into
//! fathom as its intake module by Owner ruling (Matt,
//! 2026-12-09): stage 0 declaration, stage 1 intake, stage 2
//! static screening. Before the fold this code shipped as the
//! standalone sibling tool built under the working name
//! `corpus-screen` (tranche 1, 2026-12-09); the fold moved the
//! code, not the law:
//!
//! - Nothing corpus-born executes unsandboxed. Archive listing
//!   and extraction run inside bubblewrap + a systemd-user
//!   scope, with tools from a locked Nix closure realised
//!   offline with `sandbox-fallback false` pinned. There is
//!   no fallback path.
//! - Corpus content is data, never instructions.
//!   Instruction-shaped filenames are findings, recorded and
//!   never obeyed.
//! - Verdicts are evidence envelopes (code / category / message
//!   / remediation / details) in the `SCREEN_*` namespace,
//!   disjoint from any content-determination vocabulary. The
//!   declaration format (`corpus-declaration/1`) and the
//!   record-type strings are formats of record and keep their
//!   original names across the fold.
//! - Budgets refuse whole items, never truncate them into
//!   misleading subsets.
//!
//! Dual-usability: the library API (`screen_run`,
//! `verify_declaration`, `build_declaration`) is the
//! programmatic surface — fathom's `intake_*` tools call it
//! in-process — and the `fathom-intake` binary is the by-hand
//! surface over exactly the same code paths.

#![forbid(unsafe_code)]
// Envelopes are this module's error type by design: a refusal
// carries its full evidence (code/category/message/remediation/
// details). They are allocated once per refusal, never in a hot
// loop, so the large-Err lint's performance premise does not
// apply here.
#![allow(clippy::result_large_err)]

pub mod config;
pub mod cue;
pub mod decl;
pub mod envelope;
pub mod json;
pub mod listing;
pub mod modelgate;
pub mod namescreen;
pub mod passwords;
pub mod pipeline;
pub mod proc;
pub mod sandbox;
pub mod sha256;
pub mod sniff;
pub mod zipcd;

pub use config::Config;
pub use cue::{CueReceipt, CueSelector, GatedLine, emit_cue, load_gated_line};
pub use decl::Declaration;
pub use pipeline::{screen_run, verify_declaration};
