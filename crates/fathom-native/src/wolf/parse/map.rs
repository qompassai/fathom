//! `.mps` map files.
//!
//! File wrapper: 20-byte magic (10 zero bytes, `WOLFM\0`, the UTF-8 flag
//! byte 0x55 at offset 16, three zero bytes), `[u32 version]`, `[u8 flag]`.
//! For version >= 0x65 the rest of the file is one LZ4 pack; below that it
//! is the raw body. This corpus mixes versions 0x64 (2 maps), 0x65 (47)
//! and 0x67 (346).
//!
//! Body: `[string map name][u32 tileset id][u32 width][u32 height]
//! [u32 event count]`; version >= 0x67 adds `[u32 unknown][u32 layer
//! count]` (older maps have 3 layers). Tile data: in UTF-8 maps an i32 of
//! -1 means no tiles are stored; otherwise width*height*layers i32 tile
//! ids follow. Then the events, each introduced by 0x6F, and a final 0x66.
//!
//! Event: `[39 30 00 00][u32 id][string name][u32 x][u32 y][u32 page
//! count][00 00 00 00]`, pages each introduced by 0x79, event closed by
//! 0x70. Page layout is documented on `Page`. Commands inside pages use
//! the v35 tail iff the map version is >= 0x67.

use serde::Serialize;

use crate::wolf::parse::command::{Command, RouteCommand, parse_command_list, parse_route};
use crate::wolf::parse::reader::{ParseError, Reader, Result, StringStats, TextEncoding, lz4_pack};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Page {
    pub unknown1: u32,
    pub graphic: String,
    pub graphic_direction: u8,
    pub graphic_frame: u8,
    pub graphic_opacity: u8,
    pub graphic_render_mode: u8,
    /// 37 condition bytes, verbatim (flag + switch/variable conditions).
    pub conditions: Vec<u8>,
    /// 4 movement bytes, verbatim.
    pub movement: Vec<u8>,
    pub flags: u8,
    pub route_flags: u8,
    pub route: Vec<RouteCommand>,
    pub commands: Vec<Command>,
    pub features: u32,
    pub shadow_graphic_num: u8,
    pub collision_width: u8,
    pub collision_height: u8,
    /// Present iff `features > 3`.
    pub page_transfer: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapEvent {
    pub id: u32,
    pub name: String,
    pub x: u32,
    pub y: u32,
    pub pages: Vec<Page>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GameMap {
    pub version: u32,
    /// Header byte at offset 24; semantics unassigned.
    pub header_flag: u8,
    /// UTF-8 flag byte at offset 16 of the magic (0x55 in this corpus).
    pub utf8_flag: u8,
    pub name: String,
    pub tileset_id: u32,
    pub width: u32,
    pub height: u32,
    pub layer_count: u32,
    /// Version >= 0x67 only: the extra header word before the layer count.
    pub unknown_v35: Option<u32>,
    /// Tile ids (width*height*layer_count), or None when the map stores
    /// the -1 sentinel (no tile data).
    pub tiles: Option<Vec<i32>>,
    pub events: Vec<MapEvent>,
}

fn parse_page(r: &mut Reader, v35: bool) -> Result<Page> {
    let unknown1 = r.u32()?;
    let graphic = r.string()?;
    let graphic_direction = r.u8()?;
    let graphic_frame = r.u8()?;
    let graphic_opacity = r.u8()?;
    let graphic_render_mode = r.u8()?;
    let conditions = r.bytes(37)?.to_vec();
    let movement = r.bytes(4)?.to_vec();
    let flags = r.u8()?;
    let route_flags = r.u8()?;
    let route = parse_route(r)?;
    let commands = parse_command_list(r, v35)?;
    let features = r.u32()?;
    let shadow_graphic_num = r.u8()?;
    let collision_width = r.u8()?;
    let collision_height = r.u8()?;
    let page_transfer = if features > 3 { Some(r.u8()?) } else { None };
    r.expect(&[0x7A], "page terminator")?;
    Ok(Page {
        unknown1,
        graphic,
        graphic_direction,
        graphic_frame,
        graphic_opacity,
        graphic_render_mode,
        conditions,
        movement,
        flags,
        route_flags,
        route,
        commands,
        features,
        shadow_graphic_num,
        collision_width,
        collision_height,
        page_transfer,
    })
}

fn parse_event(r: &mut Reader, v35: bool) -> Result<MapEvent> {
    r.expect(&[0x39, 0x30, 0x00, 0x00], "event magic")?;
    let id = r.u32()?;
    let name = r.string()?;
    let x = r.u32()?;
    let y = r.u32()?;
    let page_count = r.u32()?;
    let n = r.guard_count(page_count, 64, "event pages")?;
    r.expect(&[0x00, 0x00, 0x00, 0x00], "event page separator")?;
    let mut pages = Vec::with_capacity(n);
    for _ in 0..n {
        r.expect(&[0x79], "page indicator")?;
        pages.push(parse_page(r, v35)?);
    }
    r.expect(&[0x70], "event terminator")?;
    Ok(MapEvent {
        id,
        name,
        x,
        y,
        pages,
    })
}

pub fn parse_map(bytes: &[u8]) -> Result<(GameMap, StringStats)> {
    if bytes.len() < 25 {
        return Err(ParseError::Eof {
            at: 0,
            need: 25,
            have: bytes.len(),
        });
    }
    if bytes[..10].iter().any(|&b| b != 0) || &bytes[10..15] != b"WOLFM" || bytes[15] != 0 {
        return Err(ParseError::BadMagic {
            at: 0,
            what: "map magic",
        });
    }
    let utf8_flag = bytes[16];
    if bytes[17..20].iter().any(|&b| b != 0) {
        return Err(ParseError::BadMagic {
            at: 17,
            what: "map magic tail",
        });
    }
    let version = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let header_flag = bytes[24];
    let owned;
    let body: &[u8] = if version >= 0x65 {
        owned = lz4_pack(&bytes[25..])?;
        &owned
    } else {
        &bytes[25..]
    };
    let v35 = version >= 0x67;
    let mut r = Reader::new(body, TextEncoding::Utf8);
    let name = r.string()?;
    let tileset_id = r.u32()?;
    let width = r.u32()?;
    let height = r.u32()?;
    if width > 8192 || height > 8192 || (width as u64) * (height as u64) > 16_000_000 {
        return Err(ParseError::BadValue {
            at: r.pos(),
            what: "map dimensions",
            found: ((width as u64) << 32 | height as u64) as i64,
        });
    }
    let event_count = r.u32()?;
    let (unknown_v35, layer_count) = if v35 {
        let u = r.u32()?;
        let lc = r.u32()?;
        if !(1..=32).contains(&lc) {
            return Err(ParseError::BadValue {
                at: r.pos(),
                what: "layer count",
                found: lc as i64,
            });
        }
        (Some(u), lc)
    } else {
        (None, 3)
    };
    let first = r.i32()?;
    let tiles = if first == -1 {
        None
    } else {
        r.rewind(4);
        let count = (width as usize) * (height as usize) * (layer_count as usize);
        if count > r.remaining() / 4 {
            return Err(ParseError::BadCount {
                at: r.pos(),
                what: "tile data",
                count: count as u64,
            });
        }
        let mut t = Vec::with_capacity(count);
        for _ in 0..count {
            t.push(r.i32()?);
        }
        Some(t)
    };
    let mut events = Vec::new();
    loop {
        let at = r.pos();
        let indicator = r.u8()?;
        match indicator {
            0x66 => break,
            0x6F => {
                events.push(parse_event(&mut r, v35)?);
                if events.len() > 100_000 {
                    return Err(ParseError::BadCount {
                        at,
                        what: "map events",
                        count: events.len() as u64,
                    });
                }
            }
            other => {
                return Err(ParseError::BadValue {
                    at,
                    what: "event indicator",
                    found: other as i64,
                });
            }
        }
    }
    if events.len() != event_count as usize {
        return Err(ParseError::BadValue {
            at: r.pos(),
            what: "event count differs from header",
            found: events.len() as i64,
        });
    }
    r.finish()?;
    Ok((
        GameMap {
            version,
            header_flag,
            utf8_flag,
            name,
            tileset_id,
            width,
            height,
            layer_count,
            unknown_v35,
            tiles,
            events,
        },
        r.stats,
    ))
}
