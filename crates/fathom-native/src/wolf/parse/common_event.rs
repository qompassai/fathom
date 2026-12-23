//! CommonEvent.dat: the shared event library.
//!
//! Header `[0x00][9-byte magic ...46 43 00]`, version byte (0xCC = v3.5 in
//! this corpus), then one LZ4 pack to EOF. Body: `[u32 event count]
//! [events][u8 terminator >= 0x89]`, exact EOF. Verified against this
//! title's file: 2,386 events, 380,809 commands, exact consumption.

use serde::Serialize;

use crate::wolf::parse::command::{Command, parse_command_list};
use crate::wolf::parse::reader::{ParseError, Reader, Result, StringStats, TextEncoding, lz4_pack};

/// Common-event magic; index 5 is the text-mode flag (0x55 = UTF-8 in
/// this corpus), compared masked.
pub const COMMON_EVENT_MAGIC: [u8; 9] = [0x57, 0x00, 0x00, 0x4F, 0x4C, 0x00, 0x46, 0x43, 0x00];
pub const MAGIC_FLAG_INDEX: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommonEvent {
    pub id: u32,
    /// Four bytes after the id; semantics unassigned (kept verbatim).
    pub unknown_a: Vec<u8>,
    /// Seven bytes after `unknown_a`; semantics unassigned (kept verbatim).
    pub unknown_b: Vec<u8>,
    pub name: String,
    pub commands: Vec<Command>,
    pub unknown11: String,
    pub description: String,
    /// String array after the 0x8F marker.
    pub strings1: Vec<String>,
    /// Byte array (own count word).
    pub byte_array: Vec<u8>,
    /// String arrays; the section carries its own count word (not the
    /// byte array's length).
    pub string_arrays: Vec<Vec<String>>,
    /// Int arrays; likewise independently counted.
    pub int_arrays: Vec<Vec<u32>>,
    /// 0x1D (29) bytes; semantics unassigned (kept verbatim).
    pub unknown_c: Vec<u8>,
    /// Exactly 100 fixed strings (event string variables).
    pub fixed_strings: Vec<String>,
    pub string_after: String,
    /// Present iff the event tail marker was 0x92: (string, u32).
    pub tail_extra: Option<(String, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommonEvents {
    pub version: u8,
    /// Text-mode flag byte from the magic (0x55 = UTF-8).
    pub utf8_flag: u8,
    pub terminator: u8,
    pub events: Vec<CommonEvent>,
}

fn parse_event(r: &mut Reader) -> Result<CommonEvent> {
    r.expect(&[0x8E], "common event start")?;
    let id = r.u32()?;
    let unknown_a = r.bytes(4)?.to_vec();
    let unknown_b = r.bytes(7)?.to_vec();
    let name = r.string()?;
    let commands = parse_command_list(r, true)?;
    let unknown11 = r.string()?;
    let description = r.string()?;
    r.expect(&[0x8F], "common event section marker")?;
    let strings1 = {
        let c = r.u32()?;
        r.string_vec(c, "event strings")?
    };
    let bc = r.u32()?;
    let byte_array = r.byte_vec(bc, "event byte array")?;
    let sac = r.u32()?;
    let n = r.guard_count(sac, 4, "event string arrays")?;
    let mut string_arrays = Vec::with_capacity(n);
    for _ in 0..n {
        let c = r.u32()?;
        string_arrays.push(r.string_vec(c, "event string arrays")?);
    }
    let iac = r.u32()?;
    let n = r.guard_count(iac, 4, "event int arrays")?;
    let mut int_arrays = Vec::with_capacity(n);
    for _ in 0..n {
        let c = r.u32()?;
        int_arrays.push(r.u32_vec(c, "event int arrays")?);
    }
    let unknown_c = r.bytes(0x1D)?.to_vec();
    let mut fixed_strings = Vec::with_capacity(100);
    for _ in 0..100 {
        fixed_strings.push(r.string()?);
    }
    r.expect(&[0x91], "common event tail marker")?;
    let string_after = r.string()?;
    let at = r.pos();
    let tail = r.u8()?;
    let tail_extra = match tail {
        0x91 => None,
        0x92 => {
            let s = r.string()?;
            let v = r.u32()?;
            r.expect(&[0x92], "common event tail close")?;
            Some((s, v))
        }
        other => {
            return Err(ParseError::BadValue {
                at,
                what: "common event tail marker",
                found: other as i64,
            });
        }
    };
    Ok(CommonEvent {
        id,
        unknown_a,
        unknown_b,
        name,
        commands,
        unknown11,
        description,
        strings1,
        byte_array,
        string_arrays,
        int_arrays,
        unknown_c,
        fixed_strings,
        string_after,
        tail_extra,
    })
}

pub fn parse_common_events(bytes: &[u8]) -> Result<(CommonEvents, StringStats)> {
    let mut r = Reader::new(bytes, TextEncoding::Utf8);
    r.expect(&[0x00], "common event indicator")?;
    let utf8_flag =
        r.expect_magic_flag(&COMMON_EVENT_MAGIC, MAGIC_FLAG_INDEX, "common event magic")?;
    let version = r.u8()?;
    let body = lz4_pack(&bytes[r.pos()..])?;
    let mut br = Reader::new(&body, TextEncoding::Utf8);
    let count = br.u32()?;
    let n = br.guard_count(count, 64, "common events")?;
    let mut events = Vec::with_capacity(n);
    for _ in 0..n {
        events.push(parse_event(&mut br)?);
    }
    let terminator = br.u8()?;
    if terminator < 0x89 {
        return Err(ParseError::BadValue {
            at: br.pos(),
            what: "common events terminator",
            found: terminator as i64,
        });
    }
    br.finish()?;
    Ok((
        CommonEvents {
            version,
            utf8_flag,
            terminator,
            events,
        },
        br.stats,
    ))
}
