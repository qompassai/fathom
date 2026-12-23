//! wolfparse — structural parser for WOLF RPG Editor Pro v3.5 data files.
//!
//! Built for the Lanhua (藍華絢濫) GAP-2 leg: every format claim is
//! verified byte-exact against this title's extracted corpus (395 `.mps`
//! maps, the BasicData `.dat` set, and the four `.project` schemas), with
//! 100% input consumption required — a parse that leaves trailing bytes is
//! an error, not a success. All readers are bounded and panic-free on
//! malformed input (see `reader`).

pub mod command;
pub mod common_event;
pub mod database;
pub mod game_dat;
pub mod game_wolf;
pub mod map;
pub mod map_tree;
pub mod project;
pub mod reader;
pub mod tileset;
pub mod wolfcrypto;

pub use reader::{ParseError, Result, StringStats, TextEncoding};
