//! Event commands and move routes, shared by map event pages and common
//! events. Layout verified byte-exact against this title's corpus
//! (CommonEvent.dat: 380,809 commands; 395 maps: 34,763 commands).
//!
//! Command: `[u8 stored_count][u32 code][args][u8 indent][u8 string_count]
//! [strings][u8 terminator]`. `stored_count` is arg_count + 1 (wrapping u8
//! arithmetic, as in the reference readers). Terminator 1 means a move-route
//! payload follows; terminator 0 with code 201 (MOVE) also carries one.
//! v3.5 (v35) command streams append `[u8 extra_len][extra bytes]` to every
//! command.

use serde::Serialize;

use crate::wolf::parse::reader::{ParseError, Reader, Result};

/// Command code for MOVE (the only code whose terminator-0 form still
/// carries a route payload).
pub const CODE_MOVE: u32 = 201;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteCommand {
    pub id: u8,
    pub args: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MoveRoute {
    /// Five bytes preceding the flags byte; semantics unassigned by the
    /// reference readers (kept verbatim).
    pub unknown: [u8; 5],
    pub flags: u8,
    pub commands: Vec<RouteCommand>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Command {
    pub code: u32,
    pub args: Vec<u32>,
    pub indent: u8,
    pub strings: Vec<String>,
    /// Present iff the terminator byte was 1, or the code is MOVE.
    pub route: Option<MoveRoute>,
    /// v3.5 trailing payload (empty for pre-v35 streams).
    pub v35_extra: Vec<u8>,
}

pub fn parse_route_command(r: &mut Reader) -> Result<RouteCommand> {
    let id = r.u8()?;
    let argc = r.u8()?;
    let args = r.u32_vec(argc as u32, "route command args")?;
    let at = r.pos();
    r.expect(&[0x01, 0x00], "route command terminator")
        .map_err(|_| ParseError::BadMagic {
            at,
            what: "route command terminator",
        })?;
    Ok(RouteCommand { id, args })
}

/// A route: `[u32 count][count route commands]`.
pub fn parse_route(r: &mut Reader) -> Result<Vec<RouteCommand>> {
    let count = r.u32()?;
    let n = r.guard_count(count, 4, "route commands")?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(parse_route_command(r)?);
    }
    Ok(v)
}

fn parse_move_route(r: &mut Reader) -> Result<MoveRoute> {
    let raw = r.bytes(5)?;
    let mut unknown = [0u8; 5];
    unknown.copy_from_slice(raw);
    let flags = r.u8()?;
    let commands = parse_route(r)?;
    Ok(MoveRoute {
        unknown,
        flags,
        commands,
    })
}

pub fn parse_command(r: &mut Reader, v35: bool) -> Result<Command> {
    let stored = r.u8()?;
    let argc = stored.wrapping_sub(1);
    let code = r.u32()?;
    let args = r.u32_vec(argc as u32, "command args")?;
    let indent = r.u8()?;
    let scount = r.u8()?;
    let strings = r.string_vec(scount as u32, "command strings")?;
    let at = r.pos();
    let terminator = r.u8()?;
    let route = match terminator {
        1 => Some(parse_move_route(r)?),
        0 if code == CODE_MOVE => Some(parse_move_route(r)?),
        0 => None,
        other => {
            return Err(ParseError::BadValue {
                at,
                what: "command terminator",
                found: other as i64,
            });
        }
    };
    let v35_extra = if v35 {
        let n = r.u8()?;
        r.bytes(n as usize)?.to_vec()
    } else {
        Vec::new()
    };
    Ok(Command {
        code,
        args,
        indent,
        strings,
        route,
        v35_extra,
    })
}

/// A command list: `[u32 count][count commands]`.
pub fn parse_command_list(r: &mut Reader, v35: bool) -> Result<Vec<Command>> {
    let count = r.u32()?;
    // Smallest possible command: count byte + code + indent + string count
    // + terminator = 8 bytes (plus 1 v35 byte when applicable).
    let n = r.guard_count(count, 8, "commands")?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(parse_command(r, v35)?);
    }
    Ok(v)
}
