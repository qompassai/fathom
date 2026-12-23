//! Vendored unwolf 0.2.0 library modules (MIT), ported in-tree for
//! the fathom WOLF rung (GAP-1, Lanhua leg, 2026-12-22).
//!
//! unwolf is the Rust port of UberWolfLib by Sinflower
//! (<https://github.com/Sinflower/UberWolf>, MIT License); the
//! vendored copy is unwolf 0.2.0 by KATBlackCoder
//! (<https://github.com/KATBlackCoder/unwolf>, MIT License).
//! Provenance and licence text: `crates/fathom-native/src/wolf/
//! NOTICE-unwolf.md`.
//!
//! Port notes (the only deliberate divergences from upstream):
//! - module paths are `crate::wolf::uw::*`;
//! - `dxa::write` (archive packing) is not vendored — this rung
//!   censuses and extracts, it does not pack;
//! - `dxa::source` reads the archive into an owned buffer instead
//!   of memory-mapping it (this tree carries no memmap2);
//! - `error::Error` is hand-written instead of thiserror-derived
//!   (same variants, same Display strings);
//! - the upstream `game` session driver, `config` key store and
//!   `wolfx` modules are not vendored: the tool handlers in
//!   `crate::wolf` carry the session logic (mode detection and
//!   Pro key derivation from the game's key file) directly.

pub mod crypto;
pub mod dxa;
pub mod error;
pub mod fsutil;
pub mod modes;
pub mod pro;
pub mod protkey;
pub mod rng;
pub mod unprotect;
pub mod wolfrpg;

pub use error::{Error, Result};
