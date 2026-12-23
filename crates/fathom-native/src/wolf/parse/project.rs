//! `.project` schema files: the type/field layout that `.dat` database
//! bodies are decoded against.
//!
//! Two layouts exist in this corpus, both verified to exact EOF:
//! - **Pro layout** (DataBase/SysDatabase/CDataBase `.project`): per type,
//!   name, field names, data names, description, a field-type byte list
//!   (padded), an unknown string array, then three count-prefixed sections:
//!   string-arg arrays, u32-arg arrays, and u32 defaults (each section
//!   carries its own u32 count).
//! - **Basic layout** (SysDataBaseBasic.project, 2006 stock, Shift-JIS):
//!   per type only name, field names, data names, description.
//!
//! Field type bytes observed in this corpus: 0, 1, 2 — editor-side
//! metadata; they do not determine `.dat` storage kind (the `.dat`
//! index info does; see `database.rs`).

use serde::Serialize;

use crate::wolf::parse::reader::{ParseError, Reader, Result, TextEncoding};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectType {
    pub name: String,
    pub field_names: Vec<String>,
    pub data_names: Vec<String>,
    pub description: String,
    /// Pro layout only: raw field-type list bytes (first `field_names.len()`
    /// are the field types; the rest is padding).
    pub field_type_list: Vec<u8>,
    /// Pro layout only.
    pub unknown1: Vec<String>,
    /// Pro layout only: per-data-row string arguments.
    pub string_args: Vec<Vec<String>>,
    /// Pro layout only: per-data-row u32 arguments.
    pub args: Vec<Vec<u32>>,
    /// Pro layout only: per-data-row defaults.
    pub defaults: Vec<u32>,
}

impl ProjectType {
    /// Field type of field `idx`, as stored in the padded type list.
    /// Basic-layout types carry no list; callers use the `.dat` index info.
    pub fn field_type(&self, idx: usize) -> Option<u8> {
        self.field_type_list.get(idx).copied()
    }
    /// NOTE: the project field-type byte does NOT determine how the
    /// field is stored in `.dat` records — the `.dat` index info is the
    /// sole authority (see `database.rs`). This accessor exposes the raw
    /// byte only.
    #[allow(dead_code)]
    pub fn is_string_field(&self, idx: usize) -> bool {
        self.field_type(idx) == Some(1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectLayout {
    Pro,
    Basic2006,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Project {
    pub layout: ProjectLayout,
    pub types: Vec<ProjectType>,
}

fn parse_type_pro(r: &mut Reader) -> Result<ProjectType> {
    let name = r.string()?;
    let field_names = {
        let c = r.u32()?;
        r.string_vec(c, "field names")?
    };
    let data_names = {
        let c = r.u32()?;
        r.string_vec(c, "data names")?
    };
    let description = r.string()?;
    let ftl_size = r.u32()?;
    if (ftl_size as usize) < field_names.len() {
        return Err(ParseError::BadCount {
            at: r.pos(),
            what: "field type list smaller than field count",
            count: ftl_size as u64,
        });
    }
    let field_type_list = r.byte_vec(ftl_size, "field type list")?;
    let unknown1 = {
        let c = r.u32()?;
        r.string_vec(c, "type unknown strings")?
    };
    // Each trailing section carries its OWN u32 count (verified
    // byte-exact; the counts are not implied by the data-name count).
    let sa_count = r.u32()?;
    let n = r.guard_count(sa_count, 4, "row string-arg arrays")?;
    let mut string_args = Vec::with_capacity(n);
    for _ in 0..n {
        let c = r.u32()?;
        string_args.push(r.string_vec(c, "row string args")?);
    }
    let a_count = r.u32()?;
    let n = r.guard_count(a_count, 4, "row arg arrays")?;
    let mut args = Vec::with_capacity(n);
    for _ in 0..n {
        let c = r.u32()?;
        args.push(r.u32_vec(c, "row args")?);
    }
    let d_count = r.u32()?;
    let defaults = r.u32_vec(d_count, "row defaults")?;
    Ok(ProjectType {
        name,
        field_names,
        data_names,
        description,
        field_type_list,
        unknown1,
        string_args,
        args,
        defaults,
    })
}

fn parse_type_basic(r: &mut Reader) -> Result<ProjectType> {
    let name = r.string()?;
    let field_names = {
        let c = r.u32()?;
        r.string_vec(c, "field names")?
    };
    let data_names = {
        let c = r.u32()?;
        r.string_vec(c, "data names")?
    };
    let description = r.string()?;
    Ok(ProjectType {
        name,
        field_names,
        data_names,
        description,
        field_type_list: Vec::new(),
        unknown1: Vec::new(),
        string_args: Vec::new(),
        args: Vec::new(),
        defaults: Vec::new(),
    })
}

fn parse_with(
    bytes: &[u8],
    enc: TextEncoding,
    basic: bool,
) -> Result<(Project, crate::wolf::parse::reader::StringStats)> {
    let mut r = Reader::new(bytes, enc);
    let count = r.u32()?;
    let n = r.guard_count(count, 20, "project types")?;
    let mut types = Vec::with_capacity(n);
    for _ in 0..n {
        types.push(if basic {
            parse_type_basic(&mut r)?
        } else {
            parse_type_pro(&mut r)?
        });
    }
    r.finish()?;
    Ok((
        Project {
            layout: if basic {
                ProjectLayout::Basic2006
            } else {
                ProjectLayout::Pro
            },
            types,
        },
        r.stats,
    ))
}

/// Parse a `.project` file. The Pro layout is tried first (strict, exact
/// EOF); the 2006 basic layout is the fallback. If both fail, the Pro
/// error is returned.
pub fn parse_project(
    bytes: &[u8],
    enc: TextEncoding,
) -> Result<(Project, crate::wolf::parse::reader::StringStats)> {
    match parse_with(bytes, enc, false) {
        Ok(v) => Ok(v),
        Err(pro_err) => match parse_with(bytes, enc, true) {
            Ok(v) => Ok(v),
            Err(_) => Err(pro_err),
        },
    }
}
