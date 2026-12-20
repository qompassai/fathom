//! chainloader-core — estate clean-room chainloader core.
//!
//! Implements the planning half of the BepInEx 5.x mechanism surface as
//! decompiled from the surviving 5.4.23.3 install (see SPEC.md in the
//! programme record): Doorstop config parsing, BepInEx-style config
//! binding, plugin discovery over `plugin.manifest` directories, and
//! dependency-ordered load planning with named refusals.
//!
//! It is a study/planning tool for the isolated seat: it reads a game
//! tree and emits a load plan. It never loads, patches or executes any
//! assembly.
//!
//! Version 0.2.0 adds the BepInEx 6 IL2CPP package census (SPEC
//! addendum §10, from the hash-verified be.733 package): the Doorstop
//! `[Il2Cpp]` config dialect and the bridging-surface inventory.

//! Folded into the fathom workspace 2026-12-19 (IL2CPP consumer-home
//! determination: hatch `~/workspace/il2cpp-consumer-home-eval-20261219/DETERMINATION.md`)
//! from the BepInEx clean-room reopening seat (programme record: hatch
//! `~/workspace/third-party-tool-cleanroom-20261219/bepinex/`; SPEC S10
//! is the mechanism reference of record). The crate's own gate (12/12)
//! re-runs in this home; the standalone seat copy retires on
//! verification. Fathom consumes the crate through the unity-provider
//! tools `census_bepinex_package` and `plan_bepinex_plugins`
//! (crates/fathom-native/src/bepinex.rs).

pub mod config;
pub mod doorstop;
pub mod il2cpp;
pub mod ini;
pub mod manifest;
pub mod planner;
pub mod version;
