//! Game.dat: game-wide settings.
//!
//! Header `[0x00][9-byte magic ...46 4D 55]` (the final magic byte 0x55 is
//! the family's UTF-8 flag position), then a 44-byte unknown byte array,
//! then a counted string section: `string_count` (14 in this corpus)
//! length-prefixed entries follow, of which the third is the binary
//! decrypt key; the remaining fields are named below as stored. After
//! the last named field the file carries a `pro_tail` and one end byte.
//! GAP-3 characterised the tail by measurement (see the GAP-3 record):
//! 28,934 bytes uniform over `0..=127` (chi-square consistent with
//! uniform, entropy 7.00 bits/byte), no strings, no periodicity, no
//! match to the WOLF PRNG streams tested, and no relationship to
//! Game.wolf or its pool — an opaque filler pool with no established
//! semantics, accounted byte-for-byte here. The end byte equals the
//! file's version byte, the same end-byte pattern as MapTree.dat and
//! TileSetData.dat (GAP-2 residual R4).

use serde::Serialize;

use crate::wolf::parse::reader::{
    Reader, RegionStats, Result, StringStats, TextEncoding, region_stats,
};

pub const GAME_DAT_MAGIC: [u8; 9] = [0x57, 0x00, 0x00, 0x4F, 0x4C, 0x00, 0x46, 0x4D, 0x55];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GameDat {
    pub unknown1: Vec<u8>,
    pub string_count: u32,
    pub title: String,
    pub magic_string: String,
    pub decrypt_key: Vec<u8>,
    pub font_name: String,
    pub sub_fonts: Vec<String>,
    pub default_pc_graphic: String,
    pub title_plus: String,
    pub road: String,
    pub gauge: String,
    pub startup_msg: String,
    pub title_msg: String,
    pub string14: String,
    /// As stored (actual file length minus one in this corpus).
    pub file_size_field: u32,
    pub unknown_size: u32,
    pub word_size: u32,
    /// `word_size * 2` bytes of word data, verbatim.
    pub word_data: Vec<u8>,
    pub int_offset1: u32,
    pub int_offset2: u32,
    /// Opaque Pro tail between the last named field and the end byte,
    /// measured-characterised in GAP-3 (see module docs).
    pub pro_tail: RegionStats,
    /// Final byte of the file (the version/end byte, 0xC4 here).
    pub end_byte: u8,
}

pub fn parse_game_dat(bytes: &[u8]) -> Result<(GameDat, StringStats)> {
    let mut r = Reader::new(bytes, TextEncoding::Utf8);
    r.expect(&[0x00], "game.dat indicator")?;
    r.expect(&GAME_DAT_MAGIC, "game.dat magic")?;
    let u1n = r.u32()?;
    let unknown1 = r.byte_vec(u1n, "game.dat unknown1")?;
    let string_count = r.u32()?;
    let title = r.string()?;
    let magic_string = r.string()?;
    let kn = r.u32()?;
    let decrypt_key = r.byte_vec(kn, "game.dat decrypt key")?;
    let font_name = r.string()?;
    let mut sub_fonts = Vec::with_capacity(3);
    for _ in 0..3 {
        sub_fonts.push(r.string()?);
    }
    let default_pc_graphic = r.string()?;
    let title_plus = r.string()?;
    let road = r.string()?;
    let gauge = r.string()?;
    let startup_msg = r.string()?;
    let title_msg = r.string()?;
    let string14 = r.string()?;
    let file_size_field = r.u32()?;
    let unknown_size = r.u32()?;
    let word_size = r.u32()?;
    let word_data = r.bytes((word_size as usize).saturating_mul(2))?.to_vec();
    let int_offset1 = r.u32()?;
    let int_offset2 = r.u32()?;
    let rest = r.bytes(r.remaining())?;
    if rest.is_empty() {
        return Err(crate::wolf::parse::reader::ParseError::Eof {
            at: r.pos(),
            need: 1,
            have: 0,
        });
    }
    let (tail, end) = rest.split_at(rest.len() - 1);
    let pro_tail = region_stats(tail);
    let end_byte = end[0];
    r.finish()?;
    Ok((
        GameDat {
            unknown1,
            string_count,
            title,
            magic_string,
            decrypt_key,
            font_name,
            sub_fonts,
            default_pc_graphic,
            title_plus,
            road,
            gauge,
            startup_msg,
            title_msg,
            string14,
            file_size_field,
            unknown_size,
            word_size,
            word_data,
            int_offset1,
            int_offset2,
            pro_tail,
            end_byte,
        },
        r.stats,
    ))
}
