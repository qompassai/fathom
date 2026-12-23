//! Database `.dat` files (DataBase / SysDatabase / CDataBase /
//! SysDataBaseBasic), decoded against their sibling `.project` schema.
//!
//! **Pro layout** (v0xC4 in this corpus): header `[0x00][9-byte magic]`,
//! version byte, then one LZ4 pack spanning to EOF. Decompressed body:
//! `[u32 type count]` then per type `[i32 separator = -2][u32 unknown1]
//! [u32 fields_size][fields_size x u32 index info][u32 data_size][records]`.
//! The index info is in field order: entry j is 1000 + field j's ordinal
//! among int-stored fields, or 2000 + its ordinal among string-stored
//! fields. A record stores all int fields as u32s, then all string fields
//! as strings. If `unknown1` equals
//! 0x0001D4C0, one extra string sits between the fields_size word and the
//! index info. The body ends with a trailing byte equal to the version
//! byte. The magic's index-5 byte is the text-mode flag (0x55 = UTF-8).
//!
//! **Basic layout** (SysDataBaseBasic.dat, 2006 stock, v0xC0, Shift-JIS):
//! `[10 zero bytes][version][u32 type count]`, per type `[u32 fields_size]
//! [index info][u32 data_size][records]`, trailing byte = version. No LZ4,
//! no separators.

use serde::Serialize;

use crate::wolf::parse::project::{Project, ProjectLayout};
use crate::wolf::parse::reader::{ParseError, Reader, Result, StringStats, TextEncoding, lz4_pack};

/// Database magic; index 5 is the text-mode flag (0x55 = UTF-8 in this
/// corpus) and is compared masked, then recorded on the `Database`.
pub const DATABASE_MAGIC: [u8; 9] = [0x57, 0x00, 0x00, 0x4F, 0x4C, 0x00, 0x46, 0x4D, 0x00];
pub const MAGIC_FLAG_INDEX: usize = 5;
pub const STRING_INDICATOR: u32 = 0x0001_D4C0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DbRecord {
    pub ints: Vec<u32>,
    pub strings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DbType {
    /// Pro layout only: the -2 separator value, as stored.
    pub separator: Option<i32>,
    /// Pro layout only.
    pub unknown1: Option<u32>,
    /// Raw index-info entries (one per field in `fields_size`).
    pub field_info: Vec<u32>,
    /// Pro layout only: extra string present iff unknown1 ==
    /// STRING_INDICATOR; stored between fields_size and the index info.
    pub note: Option<String>,
    pub records: Vec<DbRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Database {
    pub layout: ProjectLayout,
    pub version: u8,
    /// Text-mode flag byte from the magic (0x55 = UTF-8); basic layout has
    /// no magic and reports 0.
    pub utf8_flag: u8,
    pub types: Vec<DbType>,
}

/// Validate one type's index info and return (int count, string count).
///
/// The list is in field order: entry `j` describes field `j`, and its
/// value is 1000 + the field's ordinal among int-stored fields, or
/// 2000 + its ordinal among string-stored fields (ordinals sequential
/// per kind — validated here). The index info is the SOLE authority for
/// the record layout: the project schema's field-type bytes do not
/// determine storage kind (counterexamples in this corpus: DataBase
/// type 2's type-0 fields are string-stored; DataBase type 0's type-2
/// fields are int-stored).
fn decode_field_info(r: &Reader, info: &[u32]) -> Result<(usize, usize)> {
    let mut next_int = 0u32;
    let mut next_str = 0u32;
    for &v in info {
        match v {
            1000..=1999 => {
                if v - 1000 != next_int {
                    return Err(ParseError::BadValue {
                        at: r.pos(),
                        what: "int field ordinal out of sequence",
                        found: v as i64,
                    });
                }
                next_int += 1;
            }
            2000..=u32::MAX => {
                if v - 2000 != next_str {
                    return Err(ParseError::BadValue {
                        at: r.pos(),
                        what: "string field ordinal out of sequence",
                        found: v as i64,
                    });
                }
                next_str += 1;
            }
            _ => {
                return Err(ParseError::BadValue {
                    at: r.pos(),
                    what: "field index info",
                    found: v as i64,
                });
            }
        }
    }
    Ok((next_int as usize, next_str as usize))
}

fn parse_records(
    r: &mut Reader,
    data_size: u32,
    int_count: usize,
    string_count: usize,
) -> Result<Vec<DbRecord>> {
    // Minimum on-disk size of one record (zero for field-less types).
    let min_rec = int_count * 4 + string_count * 5;
    let n = if min_rec == 0 {
        if data_size as usize > crate::wolf::parse::reader::MAX_COUNT {
            return Err(ParseError::BadCount {
                at: r.pos(),
                what: "database records",
                count: data_size as u64,
            });
        }
        data_size as usize
    } else {
        r.guard_count(data_size, min_rec, "database records")?
    };
    let mut records = Vec::with_capacity(n);
    for _ in 0..n {
        let mut ints = Vec::with_capacity(int_count);
        for _ in 0..int_count {
            ints.push(r.u32()?);
        }
        let mut strings = Vec::with_capacity(string_count);
        for _ in 0..string_count {
            strings.push(r.string()?);
        }
        records.push(DbRecord { ints, strings });
    }
    Ok(records)
}

/// Cross-check that binds the `.dat` body to its `.project` schema:
/// the record count equals the project's data-name count. Verified to
/// hold for every type in this corpus.
fn cross_check(r: &Reader, type_idx: usize, project: &Project, data_size: u32) -> Result<()> {
    let ptype = &project.types[type_idx];
    if data_size as usize != ptype.data_names.len() {
        return Err(ParseError::BadValue {
            at: r.pos(),
            what: "data size differs from project data name count",
            found: data_size as i64,
        });
    }
    Ok(())
}

fn parse_type_body(
    r: &mut Reader,
    type_idx: usize,
    project: &Project,
    pro: bool,
) -> Result<DbType> {
    let (separator, unknown1) = if pro {
        let sep = r.i32()?;
        if sep != -2 {
            return Err(ParseError::BadValue {
                at: r.pos(),
                what: "type separator",
                found: sep as i64,
            });
        }
        (Some(sep), Some(r.u32()?))
    } else {
        (None, None)
    };
    let fields_size = r.u32()?;
    // The indicator string sits between fields_size and the index info
    // (verified byte-exact; reading it after the records corrupts the
    // stream — this was the one ordering bug in the Python prototype too).
    let note = if unknown1 == Some(STRING_INDICATOR) {
        Some(r.string()?)
    } else {
        None
    };
    let field_info = r.u32_vec(fields_size, "field index info")?;
    let (int_count, string_count) = decode_field_info(r, &field_info)?;
    let data_size = r.u32()?;
    cross_check(r, type_idx, project, data_size)?;
    let records = parse_records(r, data_size, int_count, string_count)?;
    Ok(DbType {
        separator,
        unknown1,
        field_info,
        note,
        records,
    })
}

fn parse_pro_body(
    body: &[u8],
    project: &Project,
    version: u8,
    utf8_flag: u8,
) -> Result<(Database, StringStats)> {
    let mut r = Reader::new(body, TextEncoding::Utf8);
    let count = r.u32()?;
    if count as usize != project.types.len() {
        return Err(ParseError::BadValue {
            at: r.pos(),
            what: "database type count differs from project",
            found: count as i64,
        });
    }
    let mut types = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        types.push(parse_type_body(&mut r, i, project, true)?);
    }
    let trailing = r.u8()?;
    if trailing != version {
        return Err(ParseError::BadValue {
            at: r.pos(),
            what: "database trailing byte differs from version",
            found: trailing as i64,
        });
    }
    r.finish()?;
    Ok((
        Database {
            layout: ProjectLayout::Pro,
            version,
            utf8_flag,
            types,
        },
        r.stats,
    ))
}

fn parse_basic_body(bytes: &[u8], project: &Project) -> Result<(Database, StringStats)> {
    let mut r = Reader::new(bytes, TextEncoding::ShiftJis);
    r.expect(&[0u8; 10], "basic database header")?;
    let version = r.u8()?;
    if version != 0xC0 {
        return Err(ParseError::BadValue {
            at: r.pos(),
            what: "basic database version",
            found: version as i64,
        });
    }
    let count = r.u32()?;
    if count as usize != project.types.len() {
        return Err(ParseError::BadValue {
            at: r.pos(),
            what: "database type count differs from project",
            found: count as i64,
        });
    }
    let mut types = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        types.push(parse_type_body(&mut r, i, project, false)?);
    }
    let trailing = r.u8()?;
    if trailing != version {
        return Err(ParseError::BadValue {
            at: r.pos(),
            what: "database trailing byte differs from version",
            found: trailing as i64,
        });
    }
    r.finish()?;
    Ok((
        Database {
            layout: ProjectLayout::Basic2006,
            version,
            utf8_flag: 0,
            types,
        },
        r.stats,
    ))
}

/// Parse a database `.dat` against its project schema. The basic layout is
/// detected by its all-zero 10-byte header + 0xC0 version; everything else
/// must carry the database magic.
pub fn parse_database(bytes: &[u8], project: &Project) -> Result<(Database, StringStats)> {
    if bytes.len() >= 11 && bytes[..10].iter().all(|&b| b == 0) && bytes[10] == 0xC0 {
        return parse_basic_body(bytes, project);
    }
    let mut r = Reader::new(bytes, TextEncoding::Utf8);
    r.expect(&[0x00], "database indicator")?;
    let utf8_flag = r.expect_magic_flag(&DATABASE_MAGIC, MAGIC_FLAG_INDEX, "database magic")?;
    let version = r.u8()?;
    let body = lz4_pack(&bytes[r.pos()..])?;
    parse_pro_body(&body, project, version, utf8_flag)
}
