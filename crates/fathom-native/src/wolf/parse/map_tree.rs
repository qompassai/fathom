//! MapTree.dat and MapTreeOpenStatus.dat: the editor's map tree.
//!
//! MapTree.dat: `[10 zero bytes][u8 version = 0x90][u32 node count]
//! [count x (i32 parent, i32 map id)][u8 end byte]`. Verified against this
//! corpus: 395 nodes, ids exactly 0..=394 each once, every parent either
//! -1 (root) or another node's id. The end byte (0xBC here) is a named
//! field; checksum candidates (byte sum, XOR, CRC-8, id/parent sums, node
//! counts) were tested and none reproduces it — semantics open, value
//! recorded.
//!
//! MapTreeOpenStatus.dat: `[20 zero bytes][u32 count][count flag bytes,
//! each 0 or 1][u8 end byte]`. This corpus: 396 flags (342 set), end byte
//! 0x26.

use serde::Serialize;

use crate::wolf::parse::reader::{ParseError, Reader, Result, StringStats, TextEncoding};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapTreeNode {
    pub parent: i32,
    pub id: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapTree {
    pub version: u8,
    pub nodes: Vec<MapTreeNode>,
    pub end_byte: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapTreeOpenStatus {
    pub flags: Vec<u8>,
    pub end_byte: u8,
}

pub fn parse_map_tree(bytes: &[u8]) -> Result<(MapTree, StringStats)> {
    let mut r = Reader::new(bytes, TextEncoding::Utf8);
    r.expect(&[0u8; 10], "map tree header")?;
    let version = r.u8()?;
    let count = r.u32()?;
    // Structural identity: header 15 + count*8 + 1 end byte == file length.
    if 15usize
        .checked_add((count as usize).saturating_mul(8))
        .and_then(|v| v.checked_add(1))
        != Some(bytes.len())
    {
        return Err(ParseError::BadCount {
            at: r.pos(),
            what: "map tree node count inconsistent with file length",
            count: count as u64,
        });
    }
    let mut nodes = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let parent = r.i32()?;
        let id = r.i32()?;
        nodes.push(MapTreeNode { parent, id });
    }
    let end_byte = r.u8()?;
    r.finish()?;
    Ok((
        MapTree {
            version,
            nodes,
            end_byte,
        },
        r.stats,
    ))
}

pub fn parse_map_tree_open_status(bytes: &[u8]) -> Result<(MapTreeOpenStatus, StringStats)> {
    let mut r = Reader::new(bytes, TextEncoding::Utf8);
    r.expect(&[0u8; 20], "map tree open status header")?;
    let count = r.u32()?;
    let flags = r.byte_vec(count, "open status flags")?;
    for (i, &f) in flags.iter().enumerate() {
        if f > 1 {
            return Err(ParseError::BadValue {
                at: 24 + i,
                what: "open status flag",
                found: f as i64,
            });
        }
    }
    let end_byte = r.u8()?;
    r.finish()?;
    Ok((MapTreeOpenStatus { flags, end_byte }, r.stats))
}
