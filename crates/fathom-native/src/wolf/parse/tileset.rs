//! TileSetData.dat: tileset definitions.
//!
//! Header: the 10-byte TilesetA magic, `[u32 header_unknown]` (13,011 in
//! this corpus; semantics open, value recorded), `[u8 header_byte = 0]`.
//! Then tileset records until one byte remains; the file ends with an end
//! byte (0xCF here).
//!
//! Each record: 33 strings (name, base chip graphic, 31 autotile graphic
//! slots — unused slots are empty strings), then two sub-blocks:
//! `[0xFF][u32 count][count x u8 tile settings]` and
//! `[0xFF][u32 count][count x u32 tile attributes]`, the two counts equal.
//! This corpus: 50 records (21 named tilesets, 29 empty slots), 16,040
//! tiles in total.

use serde::Serialize;

use crate::wolf::parse::reader::{ParseError, Reader, Result, StringStats, TextEncoding};

pub const TILESET_MAGIC: [u8; 10] = [0x00, 0x57, 0x00, 0x00, 0x4F, 0x4C, 0x55, 0x46, 0x4D, 0x00];
pub const STRINGS_PER_TILESET: usize = 33;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tileset {
    pub name: String,
    pub chip_graphic: String,
    pub autotile_graphics: Vec<String>,
    /// Per-tile setting bytes (passage etc.), one per tile.
    pub tile_settings: Vec<u8>,
    /// Per-tile attributes, one u32 per tile; same length as settings.
    pub tile_attributes: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TileSetData {
    pub header_unknown: u32,
    pub header_byte: u8,
    pub tilesets: Vec<Tileset>,
    pub end_byte: u8,
}

fn parse_tileset(r: &mut Reader) -> Result<Tileset> {
    let mut strings = Vec::with_capacity(STRINGS_PER_TILESET);
    for _ in 0..STRINGS_PER_TILESET {
        strings.push(r.string()?);
    }
    let mut it = strings.into_iter();
    let name = it.next().unwrap_or_default();
    let chip_graphic = it.next().unwrap_or_default();
    let autotile_graphics: Vec<String> = it.collect();

    r.expect(&[0xFF], "tileset settings block marker")?;
    let count_a = r.u32()?;
    let tile_settings = r.byte_vec(count_a, "tile settings")?;
    r.expect(&[0xFF], "tileset attributes block marker")?;
    let count_b = r.u32()?;
    if count_b != count_a {
        return Err(ParseError::BadValue {
            at: r.pos(),
            what: "tileset settings/attributes count mismatch",
            found: count_b as i64,
        });
    }
    let tile_attributes = r.u32_vec(count_b, "tile attributes")?;
    Ok(Tileset {
        name,
        chip_graphic,
        autotile_graphics,
        tile_settings,
        tile_attributes,
    })
}

pub fn parse_tileset_data(bytes: &[u8]) -> Result<(TileSetData, StringStats)> {
    let mut r = Reader::new(bytes, TextEncoding::Utf8);
    r.expect(&TILESET_MAGIC, "tileset magic")?;
    let header_unknown = r.u32()?;
    let header_byte = r.u8()?;
    let mut tilesets = Vec::new();
    while r.remaining() > 1 {
        tilesets.push(parse_tileset(&mut r)?);
        if tilesets.len() > 4096 {
            return Err(ParseError::BadCount {
                at: r.pos(),
                what: "tilesets",
                count: tilesets.len() as u64,
            });
        }
    }
    let end_byte = r.u8()?;
    r.finish()?;
    Ok((
        TileSetData {
            header_unknown,
            header_byte,
            tilesets,
            end_byte,
        },
        r.stats,
    ))
}
