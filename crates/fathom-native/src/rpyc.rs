//! Ren'Py `.rpyc` decompiler rung.
//!
//! A `.rpyc` file is Ren'Py's compiled script form: an
//! `RENPY RPC2` container whose slots hold zlib-wrapped
//! pickles of the Ren'Py AST (slot 1 the script, slot 2
//! its translation mirror). This rung parses the
//! container, unpickles slot 1 with a restricted
//! interpreter that constructs only this module's own
//! mirror types, censuses the result, and emits a
//! readable script reconstruction.
//!
//! SECURITY BOUNDARY: pickle is a bytecode for a stack
//! machine with opcodes that import and call arbitrary
//! code. A real unpickler on an untrusted `.rpyc` is
//! remote code execution by design, and is FORBIDDEN
//! here. The interpreter below is the boundary: an
//! allowlist of data opcodes over a closed value
//! domain. Globals resolve only against a nameable
//! allowlist (mirror classes plus the data-only
//! displayable factories the corpus names); objects
//! are constructed only for the mirror class set, with
//! empty constructor arguments; the only callable
//! reductions are `renpy.astsupport.PyExpr` (an
//! expression string with five provenance arguments)
//! and `collections.defaultdict` (a dict).
//! Anything else refuses with the opcode, global, or
//! class named.
//!
//! Shared identity is load-bearing: Ren'Py's compiler
//! memoizes subobjects, and a pickle may fetch a
//! memoized object while it is still under
//! construction (the corpus exercises this 204 times
//! across 21 files). Mirror aggregates are therefore
//! `Rc<RefCell<…>>` values mutated in place by BUILD
//! and SETITEMS, never cloned on memo fetch.
//!
//! Proven bounds (game #8's paired corpus, 21 game
//! files + 61 Ren'Py common files, measured 2026-12-05):
//! RPC2 containers only — a pre-RPC2 bare zlib stream
//! (RPYC1) refuses with the bound named. Pickle
//! protocol ≤ 5. PyCode state version 1 only. The
//! mirror class set is exactly the node set those 82
//! files exercise (Ren'Py 8.2); a class outside it
//! refuses by name rather than guessing a shape.
//!
//! Honesty contract: the reconstruction is structural.
//! Node-for-node equivalence on the supported set is
//! the bar; formatting, comments, blank lines, and the
//! original quote style are NOT recoverable from the
//! compiled form and are not claimed.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{
    GAME_EXTRACT_BYTES_MAX, RPYC_FILE_BYTES_MAX, RPYC_FILES_MAX, RPYC_PICKLE_NODES_MAX,
    RPYC_SLOT_BYTES_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

fn mismatch(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message.into()).with_target("renpy rpyc")
}

fn unsupported(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message.into()).with_target("renpy rpyc")
}

fn shape(message: String) -> FathomError {
    unsupported(format!("rpyc shape: {message}"))
}

fn resource(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ResourceConstraint, message.into()).with_target("renpy rpyc")
}

/// Deepest nesting the census and emission walks
/// follow. Real scripts nest a few dozen levels; the
/// cap exists so a crafted graph cannot turn a walk
/// into unbounded recursion.
const WALK_DEPTH_MAX: usize = 256;

/// Field key under which BUILD stores a non-dict
/// object state verbatim (the PyCode 7-tuple rides
/// here). Not a Ren'Py field name; the NUL prefix
/// keeps it out of every real field namespace.
const TUPLE_STATE_KEY: &str = "\u{0}tuple_state";

// ----------------------------------------------------------------
// The closed value domain of the restricted unpickler.
// ----------------------------------------------------------------

/// A `renpy.astsupport.PyExpr`: a source string, the
/// five further reduction arguments the compiler
/// stores with it (filename, line number, and three
/// integers — provenance carried uninterpreted), plus
/// any attribute state BUILD applied (the corpus
/// applies none; the shape is supported, not assumed).
#[derive(Clone, Debug)]
struct PyExprValue {
    source: String,
    extra: Vec<PickleValue>,
    attrs: Vec<(String, PickleValue)>,
}

/// One constructed mirror object: a class name, its
/// field state (BUILD dict state, in insertion order),
/// and dict items for dict-subclass mirrors
/// (RevertableDict) and SETITEM targets.
#[derive(Clone, Debug)]
struct ObjectValue {
    name: String,
    fields: Vec<(String, PickleValue)>,
    items: Vec<(PickleValue, PickleValue)>,
}

/// The only values the unpickler can construct. There
/// is no code value, no callable, and no reference to
/// anything outside this domain: a ClassRef is a name
/// string, usable only as a NEWOBJ class or a REDUCE
/// callable the interpreter itself gates.
#[derive(Clone, Debug)]
enum PickleValue {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Rc<RefCell<Vec<PickleValue>>>),
    Tuple(Vec<PickleValue>),
    Dict(Rc<RefCell<Vec<(PickleValue, PickleValue)>>>),
    Set(Rc<RefCell<Vec<PickleValue>>>),
    ClassRef(String),
    PyExpr(Rc<RefCell<PyExprValue>>),
    Object(Rc<RefCell<ObjectValue>>),
}

/// Lowercase hex of a digest byte string (the sha2
/// output array carries no LowerHex impl in this
/// version, so digests are formatted byte by byte).
fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn value_kind(value: &PickleValue) -> &'static str {
    match value {
        PickleValue::None => "none",
        PickleValue::Bool(_) => "bool",
        PickleValue::Int(_) => "int",
        PickleValue::Float(_) => "float",
        PickleValue::Str(_) => "string",
        PickleValue::Bytes(_) => "bytes",
        PickleValue::List(_) => "list",
        PickleValue::Tuple(_) => "tuple",
        PickleValue::Dict(_) => "dict",
        PickleValue::Set(_) => "set",
        PickleValue::ClassRef(_) => "class reference",
        PickleValue::PyExpr(_) => "pyexpr",
        PickleValue::Object(_) => "object",
    }
}

/// A hashable projection of a value, for dict key
/// identity. Containers and objects are not keys in
/// the corpus's dicts; anything unhashable refuses.
#[derive(Clone, Debug, PartialEq)]
enum DictKey {
    None,
    Bool(bool),
    Int(i64),
    Str(String),
    Bytes(Vec<u8>),
    Tuple(Vec<DictKey>),
}

fn dict_key(value: &PickleValue) -> Result<DictKey, FathomError> {
    match value {
        PickleValue::None => Ok(DictKey::None),
        PickleValue::Bool(flag) => Ok(DictKey::Bool(*flag)),
        PickleValue::Int(number) => Ok(DictKey::Int(*number)),
        PickleValue::Str(text) => Ok(DictKey::Str(text.clone())),
        PickleValue::Bytes(bytes) => Ok(DictKey::Bytes(bytes.clone())),
        PickleValue::Tuple(items) => {
            let mut keys = Vec::with_capacity(items.len());
            for item in items {
                keys.push(dict_key(item)?);
            }
            Ok(DictKey::Tuple(keys))
        }
        other => Err(shape(format!(
            "{} value used as a dict key",
            value_kind(other)
        ))),
    }
}

/// Insert or replace a pair in an ordered pair list,
/// keyed by dict-key identity.
fn pairs_insert(
    pairs: &mut Vec<(PickleValue, PickleValue)>,
    key: PickleValue,
    value: PickleValue,
) -> Result<(), FathomError> {
    let wanted = dict_key(&key)?;
    for (existing_key, existing_value) in pairs.iter_mut() {
        if dict_key(existing_key).ok() == Some(wanted.clone()) {
            *existing_value = value;
            return Ok(());
        }
    }
    pairs.push((key, value));
    Ok(())
}

fn pairs_get<'a>(
    pairs: &'a [(PickleValue, PickleValue)],
    wanted: &DictKey,
) -> Option<&'a PickleValue> {
    pairs.iter().find_map(|(key, value)| {
        if dict_key(key).ok().as_ref() == Some(wanted) {
            Some(value)
        } else {
            None
        }
    })
}

/// The pair list of a dict-like value: a Dict's pairs,
/// or an Object's dict items (RevertableDict mirrors).
fn value_pairs(value: &PickleValue) -> Option<Vec<(PickleValue, PickleValue)>> {
    match value {
        PickleValue::Dict(pairs) => Some(pairs.borrow().clone()),
        PickleValue::Object(object) => Some(object.borrow().items.clone()),
        _ => None,
    }
}

/// The element list of a sequence value (list or
/// tuple), cloned out of the shared cell.
fn seq_items(value: &PickleValue) -> Option<Vec<PickleValue>> {
    match value {
        PickleValue::List(items) => Some(items.borrow().clone()),
        PickleValue::Tuple(items) => Some(items.clone()),
        _ => None,
    }
}

/// The source text of an expression value: a PyExpr's
/// source, or a plain string (the corpus stores some
/// expression slots, like If conditions and With
/// expressions, as bare strings).
fn expr_text(value: &PickleValue) -> Option<String> {
    match value {
        PickleValue::PyExpr(expr) => Some(expr.borrow().source.clone()),
        PickleValue::Str(text) => Some(text.clone()),
        _ => None,
    }
}

// ----------------------------------------------------------------
// Field accessors over mirror objects.
// ----------------------------------------------------------------

fn field(object: &ObjectValue, key: &str) -> Option<PickleValue> {
    object
        .fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.clone())
}

fn field_str<'a>(object: &'a ObjectValue, key: &str) -> Option<&'a str> {
    match object.fields.iter().find(|(name, _)| name == key) {
        Some((_, PickleValue::Str(text))) => Some(text.as_str()),
        _ => None,
    }
}

fn field_int(object: &ObjectValue, key: &str) -> Option<i64> {
    match field(object, key) {
        Some(PickleValue::Int(number)) => Some(number),
        _ => None,
    }
}

fn field_bool(object: &ObjectValue, key: &str) -> Option<bool> {
    match field(object, key) {
        Some(PickleValue::Bool(flag)) => Some(flag),
        _ => None,
    }
}

fn field_seq(object: &ObjectValue, key: &str) -> Option<Vec<PickleValue>> {
    field(object, key).and_then(|value| seq_items(&value))
}

fn field_object(object: &ObjectValue, key: &str) -> Option<Rc<RefCell<ObjectValue>>> {
    match field(object, key) {
        Some(PickleValue::Object(inner)) => Some(inner),
        _ => None,
    }
}

fn field_expr(object: &ObjectValue, key: &str) -> Option<String> {
    field(object, key).and_then(|value| expr_text(&value))
}

// ----------------------------------------------------------------
// Allowlists: the mirror class set the corpus proves,
// and the further globals a pickle may NAME (as data
// values — screen displayable factories and the like)
// but never construct or call.
// ----------------------------------------------------------------

const MIRROR_CLASSES: &[&str] = &[
    "renpy.ast.Call",
    "renpy.ast.Default",
    "renpy.ast.Define",
    "renpy.ast.EarlyPython",
    "renpy.ast.Hide",
    "renpy.ast.If",
    "renpy.ast.Image",
    "renpy.ast.Init",
    "renpy.ast.Jump",
    "renpy.ast.Label",
    "renpy.ast.Menu",
    "renpy.ast.Pass",
    "renpy.ast.PyCode",
    "renpy.ast.Python",
    "renpy.ast.Return",
    "renpy.ast.Say",
    "renpy.ast.Scene",
    "renpy.ast.Screen",
    "renpy.ast.Show",
    "renpy.ast.Style",
    "renpy.ast.Transform",
    "renpy.ast.TranslateSay",
    "renpy.ast.UserStatement",
    "renpy.ast.While",
    "renpy.ast.With",
    "renpy.atl.RawBlock",
    "renpy.atl.RawChild",
    "renpy.atl.RawMultipurpose",
    "renpy.atl.RawOn",
    "renpy.atl.RawRepeat",
    "renpy.parameter.ArgumentInfo",
    "renpy.parameter.Parameter",
    "renpy.parameter.Signature",
    "renpy.revertable.RevertableDict",
    "renpy.sl2.slast.SLBlock",
    "renpy.sl2.slast.SLDefault",
    "renpy.sl2.slast.SLDisplayable",
    "renpy.sl2.slast.SLFor",
    "renpy.sl2.slast.SLIf",
    "renpy.sl2.slast.SLPython",
    "renpy.sl2.slast.SLScreen",
    "renpy.sl2.slast.SLTransclude",
    "renpy.sl2.slast.SLUse",
];

const NAMEABLE_EXTRA: &[&str] = &[
    "builtins.list",
    "collections.defaultdict",
    "renpy.astsupport.PyExpr",
    "renpy.display.behavior.AreaPicker",
    "renpy.display.behavior.Button",
    "renpy.display.behavior.Input",
    "renpy.display.behavior.OnEvent",
    "renpy.display.behavior.Timer",
    "renpy.display.dragdrop.Drag",
    "renpy.display.layout.Grid",
    "renpy.display.layout.MultiBox",
    "renpy.display.layout.Null",
    "renpy.display.layout.Side",
    "renpy.display.layout.Window",
    "renpy.sl2.sldisplayables.sl2add",
    "renpy.sl2.sldisplayables.sl2bar",
    "renpy.sl2.sldisplayables.sl2vbar",
    "renpy.sl2.sldisplayables.sl2viewport",
    "renpy.sl2.sldisplayables.sl2vpgrid",
    "renpy.text.text.Text",
    "renpy.ui._imagebutton",
    "renpy.ui._key",
    "renpy.ui._label",
    "renpy.ui._textbutton",
    "store.icon.Icon",
];

fn is_mirror_class(name: &str) -> bool {
    MIRROR_CLASSES.contains(&name)
}

fn is_nameable(name: &str) -> bool {
    is_mirror_class(name) || NAMEABLE_EXTRA.contains(&name)
}

/// A human name for a pickle opcode byte, for refusal
/// messages. Covers the protocol 0–5 opcode space.
fn opcode_name(byte: u8) -> String {
    let name = match byte {
        b'(' => "MARK",
        b')' => "EMPTY_TUPLE",
        b'.' => "STOP",
        b'0' => "POP",
        b'1' => "POP_MARK",
        b'2' => "DUP",
        b'B' => "BINBYTES",
        b'C' => "SHORT_BINBYTES",
        b'F' => "FLOAT",
        b'G' => "BINFLOAT",
        b'I' => "INT",
        b'J' => "BININT",
        b'K' => "BININT1",
        b'L' => "LONG",
        b'M' => "BININT2",
        b'N' => "NONE",
        b'P' => "PERSID",
        b'Q' => "BINPERSID",
        b'R' => "REDUCE",
        b'S' => "STRING",
        b'T' => "BINSTRING",
        b'U' => "SHORT_BINSTRING",
        b'V' => "UNICODE",
        b'X' => "BINUNICODE",
        b']' => "EMPTY_LIST",
        b'a' => "APPEND",
        b'b' => "BUILD",
        b'c' => "GLOBAL",
        b'd' => "DICT",
        b'e' => "APPENDS",
        b'g' => "GET",
        b'h' => "BINGET",
        b'i' => "INST",
        b'j' => "LONG_BINGET",
        b'l' => "LIST",
        b'o' => "OBJ",
        b'p' => "PUT",
        b'q' => "BINPUT",
        b'r' => "LONG_BINPUT",
        b's' => "SETITEM",
        b't' => "TUPLE",
        b'u' => "SETITEMS",
        b'}' => "EMPTY_DICT",
        0x80 => "PROTO",
        0x81 => "NEWOBJ",
        0x82 => "EXT1",
        0x83 => "EXT2",
        0x84 => "EXT4",
        0x85 => "TUPLE1",
        0x86 => "TUPLE2",
        0x87 => "TUPLE3",
        0x88 => "NEWTRUE",
        0x89 => "NEWFALSE",
        0x8A => "LONG1",
        0x8B => "LONG4",
        0x8C => "SHORT_BINUNICODE",
        0x8D => "BINUNICODE8",
        0x8E => "BINBYTES8",
        0x8F => "EMPTY_SET",
        0x90 => "ADDITEMS",
        0x91 => "FROZENSET",
        0x92 => "NEWOBJ_EX",
        0x93 => "STACK_GLOBAL",
        0x94 => "MEMOIZE",
        0x95 => "FRAME",
        0x96 => "BYTEARRAY8",
        0x97 => "NEXT_BUFFER",
        0x98 => "READONLY_BUFFER",
        _ => return format!("0x{byte:02X}"),
    };
    name.to_string()
}

// ----------------------------------------------------------------
// The restricted unpickler. See the module docs for
// the security boundary this type IS.
// ----------------------------------------------------------------

struct Unpickler<'a> {
    data: &'a [u8],
    pos: usize,
    stack: Vec<PickleValue>,
    marks: Vec<usize>,
    memo: HashMap<i64, PickleValue>,
    steps: usize,
}

impl<'a> Unpickler<'a> {
    fn new(data: &'a [u8]) -> Self {
        Unpickler {
            data,
            pos: 0,
            stack: Vec::new(),
            marks: Vec::new(),
            memo: HashMap::new(),
            steps: 0,
        }
    }

    fn byte(&mut self) -> Result<u8, FathomError> {
        let byte = self
            .data
            .get(self.pos)
            .copied()
            .ok_or_else(|| mismatch("pickle stream ends mid-opcode".to_string()))?;
        self.pos += 1;
        Ok(byte)
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], FathomError> {
        let end = self
            .pos
            .checked_add(count)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| mismatch("pickle stream ends mid-operand".to_string()))?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// A newline-terminated operand line (INT, LONG,
    /// FLOAT, GLOBAL, GET, PUT forms).
    fn line(&mut self) -> Result<&'a [u8], FathomError> {
        let start = self.pos;
        let mut end = start;
        while end < self.data.len() && self.data[end] != b'\n' {
            end += 1;
        }
        if end >= self.data.len() {
            return Err(mismatch("pickle stream ends mid-line-operand".to_string()));
        }
        self.pos = end + 1;
        Ok(&self.data[start..end])
    }

    fn pop(&mut self) -> Result<PickleValue, FathomError> {
        self.stack
            .pop()
            .ok_or_else(|| shape("pickle stack underflow".to_string()))
    }

    fn peek(&mut self) -> Result<PickleValue, FathomError> {
        self.stack
            .last()
            .cloned()
            .ok_or_else(|| shape("pickle stack underflow".to_string()))
    }

    /// Pop everything above the innermost mark,
    /// consuming the mark.
    fn pop_mark(&mut self) -> Result<Vec<PickleValue>, FathomError> {
        let mark = self
            .marks
            .pop()
            .ok_or_else(|| shape("pickle mark underflow".to_string()))?;
        if mark > self.stack.len() {
            return Err(shape("pickle mark beyond stack top".to_string()));
        }
        Ok(self.stack.split_off(mark))
    }

    fn memo_get(&self, index: i64) -> Result<PickleValue, FathomError> {
        self.memo
            .get(&index)
            .cloned()
            .ok_or_else(|| shape(format!("memo slot {index} fetched before it was stored")))
    }

    fn run(mut self) -> Result<PickleValue, FathomError> {
        loop {
            self.steps += 1;
            if self.steps > RPYC_PICKLE_NODES_MAX {
                return Err(resource(format!(
                    "pickle exceeds RPYC_PICKLE_NODES_MAX ({RPYC_PICKLE_NODES_MAX}) opcodes"
                )));
            }
            if self.stack.len() > RPYC_PICKLE_NODES_MAX {
                return Err(resource(
                    "pickle stack exceeds RPYC_PICKLE_NODES_MAX".to_string(),
                ));
            }
            let opcode = self.byte()?;
            match opcode {
                b'.' => {
                    if self.stack.len() != 1 {
                        return Err(shape(format!(
                            "pickle STOP with {} values on the stack",
                            self.stack.len()
                        )));
                    }
                    return Ok(self.stack.pop().expect("one value checked above"));
                }
                0x80 => {
                    let protocol = self.byte()?;
                    if protocol > 5 {
                        return Err(unsupported(format!(
                            "pickle protocol {protocol} is outside the proven bound (<= 5)"
                        )));
                    }
                }
                0x95 => {
                    // FRAME: an advisory length; the
                    // stream is parsed opcode by opcode
                    // regardless.
                    let _ = self.take(8)?;
                }
                0x94 => {
                    // MEMOIZE: store the stack top at the
                    // next sequential memo index. The
                    // clone shares the aggregate cells —
                    // identity is the point.
                    let value = self.peek()?;
                    let index = self.memo.len() as i64;
                    self.memo.insert(index, value);
                }
                b'(' => self.marks.push(self.stack.len()),
                b'0' => {
                    let _ = self.pop()?;
                }
                b'1' => {
                    let _ = self.pop_mark()?;
                }
                b'2' => {
                    let value = self.peek()?;
                    self.stack.push(value);
                }
                b'N' => self.stack.push(PickleValue::None),
                0x88 => self.stack.push(PickleValue::Bool(true)),
                0x89 => self.stack.push(PickleValue::Bool(false)),
                b'J' => {
                    let bytes = self.take(4)?;
                    let value = i32::from_le_bytes(bytes.try_into().expect("4 bytes"));
                    self.stack.push(PickleValue::Int(i64::from(value)));
                }
                b'K' => {
                    let value = self.byte()?;
                    self.stack.push(PickleValue::Int(i64::from(value)));
                }
                b'M' => {
                    let bytes = self.take(2)?;
                    let value = u16::from_le_bytes(bytes.try_into().expect("2 bytes"));
                    self.stack.push(PickleValue::Int(i64::from(value)));
                }
                b'I' => {
                    let text = line_text(self.line()?)?;
                    let value = match text.as_str() {
                        "00" => PickleValue::Bool(false),
                        "01" => PickleValue::Bool(true),
                        _ => PickleValue::Int(parse_int(&text)?),
                    };
                    self.stack.push(value);
                }
                b'L' => {
                    let text = line_text(self.line()?)?;
                    let digits = text.strip_suffix('L').unwrap_or(&text);
                    self.stack.push(PickleValue::Int(parse_int(digits)?));
                }
                0x8A | 0x8B => {
                    let length = if opcode == 0x8A {
                        usize::from(self.byte()?)
                    } else {
                        let bytes = self.take(4)?;
                        u32::from_le_bytes(bytes.try_into().expect("4 bytes")) as usize
                    };
                    let bytes = self.take(length)?;
                    self.stack.push(PickleValue::Int(decode_long(bytes)));
                }
                b'F' => {
                    let text = line_text(self.line()?)?;
                    let value: f64 = text
                        .parse()
                        .map_err(|_| shape(format!("bad FLOAT operand {text:?}")))?;
                    self.stack.push(PickleValue::Float(value));
                }
                b'G' => {
                    let bytes = self.take(8)?;
                    let value = f64::from_be_bytes(bytes.try_into().expect("8 bytes"));
                    self.stack.push(PickleValue::Float(value));
                }
                0x8C => {
                    let length = usize::from(self.byte()?);
                    let bytes = self.take(length)?;
                    self.stack.push(PickleValue::Str(decode_utf8(bytes)?));
                }
                b'X' => {
                    let bytes = self.take(4)?;
                    let length = u32::from_le_bytes(bytes.try_into().expect("4 bytes")) as usize;
                    let bytes = self.take(length)?;
                    self.stack.push(PickleValue::Str(decode_utf8(bytes)?));
                }
                0x8D => {
                    let bytes = self.take(8)?;
                    let length = u64::from_le_bytes(bytes.try_into().expect("8 bytes")) as usize;
                    let bytes = self.take(length)?;
                    self.stack.push(PickleValue::Str(decode_utf8(bytes)?));
                }
                b'C' => {
                    let length = usize::from(self.byte()?);
                    let bytes = self.take(length)?.to_vec();
                    self.stack.push(PickleValue::Bytes(bytes));
                }
                b'B' => {
                    let bytes = self.take(4)?;
                    let length = u32::from_le_bytes(bytes.try_into().expect("4 bytes")) as usize;
                    let bytes = self.take(length)?.to_vec();
                    self.stack.push(PickleValue::Bytes(bytes));
                }
                0x8E => {
                    let bytes = self.take(8)?;
                    let length = u64::from_le_bytes(bytes.try_into().expect("8 bytes")) as usize;
                    let bytes = self.take(length)?.to_vec();
                    self.stack.push(PickleValue::Bytes(bytes));
                }
                b')' => self.stack.push(PickleValue::Tuple(Vec::new())),
                b']' => self
                    .stack
                    .push(PickleValue::List(Rc::new(RefCell::new(Vec::new())))),
                b'}' => self
                    .stack
                    .push(PickleValue::Dict(Rc::new(RefCell::new(Vec::new())))),
                0x8F => self
                    .stack
                    .push(PickleValue::Set(Rc::new(RefCell::new(Vec::new())))),
                b't' => {
                    let items = self.pop_mark()?;
                    self.stack.push(PickleValue::Tuple(items));
                }
                0x85..=0x87 => {
                    let count = usize::from(opcode - 0x84);
                    if self.stack.len() < count {
                        return Err(shape("pickle stack underflow at TUPLEn".to_string()));
                    }
                    let items = self.stack.split_off(self.stack.len() - count);
                    self.stack.push(PickleValue::Tuple(items));
                }
                0x91 => {
                    let items = self.pop_mark()?;
                    self.stack
                        .push(PickleValue::Set(Rc::new(RefCell::new(items))));
                }
                b'l' => {
                    let items = self.pop_mark()?;
                    self.stack
                        .push(PickleValue::List(Rc::new(RefCell::new(items))));
                }
                b'd' => {
                    let items = self.pop_mark()?;
                    let mut pairs: Vec<(PickleValue, PickleValue)> = Vec::new();
                    let mut iter = items.into_iter();
                    while let Some(key) = iter.next() {
                        let value = iter
                            .next()
                            .ok_or_else(|| shape("DICT with an odd item count".to_string()))?;
                        pairs_insert(&mut pairs, key, value)?;
                    }
                    self.stack
                        .push(PickleValue::Dict(Rc::new(RefCell::new(pairs))));
                }
                b's' => {
                    let value = self.pop()?;
                    let key = self.pop()?;
                    let target = self.peek()?;
                    insert_pair(&target, key, value)?;
                }
                b'u' => {
                    let items = self.pop_mark()?;
                    let target = self.peek()?;
                    let mut iter = items.into_iter();
                    while let Some(key) = iter.next() {
                        let value = iter
                            .next()
                            .ok_or_else(|| shape("SETITEMS with an odd item count".to_string()))?;
                        insert_pair(&target, key, value)?;
                    }
                }
                b'a' => {
                    let value = self.pop()?;
                    let target = self.peek()?;
                    match &target {
                        PickleValue::List(items) => items.borrow_mut().push(value),
                        other => {
                            return Err(shape(format!(
                                "APPEND onto a {} value",
                                value_kind(other)
                            )));
                        }
                    }
                }
                b'e' => {
                    let items = self.pop_mark()?;
                    let target = self.peek()?;
                    match &target {
                        PickleValue::List(list) => list.borrow_mut().extend(items),
                        other => {
                            return Err(shape(format!(
                                "APPENDS onto a {} value",
                                value_kind(other)
                            )));
                        }
                    }
                }
                0x90 => {
                    let items = self.pop_mark()?;
                    let target = self.peek()?;
                    match &target {
                        PickleValue::Set(set) => {
                            let mut set = set.borrow_mut();
                            for item in items {
                                let item_key = dict_key(&item).ok();
                                let duplicate = item_key.is_some()
                                    && set
                                        .iter()
                                        .any(|existing| dict_key(existing).ok() == item_key);
                                if !duplicate {
                                    set.push(item);
                                }
                            }
                        }
                        other => {
                            return Err(shape(format!(
                                "ADDITEMS onto a {} value",
                                value_kind(other)
                            )));
                        }
                    }
                }
                b'g' => {
                    let text = line_text(self.line()?)?;
                    let index = parse_int(&text)?;
                    let value = self.memo_get(index)?;
                    self.stack.push(value);
                }
                b'h' => {
                    // BINGET: one-byte memo index. (The
                    // byte values are CPython's: h is
                    // BINGET, j is LONG_BINGET, r is
                    // LONG_BINPUT — verified against
                    // pickletools disassembly of the
                    // ground-truth corpus, whose 326,117
                    // memo fetches are all 'h'.)
                    let index = i64::from(self.byte()?);
                    let value = self.memo_get(index)?;
                    self.stack.push(value);
                }
                b'j' => {
                    let bytes = self.take(4)?;
                    let index = i64::from(u32::from_le_bytes(bytes.try_into().expect("4 bytes")));
                    let value = self.memo_get(index)?;
                    self.stack.push(value);
                }
                b'r' => {
                    let bytes = self.take(4)?;
                    let index = i64::from(u32::from_le_bytes(bytes.try_into().expect("4 bytes")));
                    let value = self.peek()?;
                    self.memo.insert(index, value);
                }
                b'p' => {
                    let text = line_text(self.line()?)?;
                    let index = parse_int(&text)?;
                    let value = self.peek()?;
                    self.memo.insert(index, value);
                }
                b'q' => {
                    let index = i64::from(self.byte()?);
                    let value = self.peek()?;
                    self.memo.insert(index, value);
                }
                b'c' => {
                    let module = line_text(self.line()?)?;
                    let name = line_text(self.line()?)?;
                    self.push_global(&module, &name)?;
                }
                0x93 => {
                    let name = self.pop()?;
                    let module = self.pop()?;
                    let (PickleValue::Str(module), PickleValue::Str(name)) = (module, name) else {
                        return Err(shape("STACK_GLOBAL operands are not strings".to_string()));
                    };
                    self.push_global(&module, &name)?;
                }
                0x81 => {
                    let args = self.pop()?;
                    let class = self.pop()?;
                    let value = self.construct(class, args)?;
                    self.stack.push(value);
                }
                0x92 => {
                    let kwargs = self.pop()?;
                    let args = self.pop()?;
                    let class = self.pop()?;
                    if let Some(pairs) = value_pairs(&kwargs)
                        && !pairs.is_empty()
                    {
                        return Err(unsupported(
                            "NEWOBJ_EX with keyword arguments is outside the proven set"
                                .to_string(),
                        ));
                    }
                    let value = self.construct(class, args)?;
                    self.stack.push(value);
                }
                b'R' => {
                    let args = self.pop()?;
                    let callable = self.pop()?;
                    let value = self.reduce(callable, args)?;
                    self.stack.push(value);
                }
                b'b' => {
                    let state = self.pop()?;
                    let target = self.peek()?;
                    apply_state(&target, state)?;
                }
                other => {
                    return Err(unsupported(format!(
                        "pickle opcode {} at stream offset {} is outside the restricted interpreter's allowlist",
                        opcode_name(other),
                        self.pos - 1
                    )));
                }
            }
        }
    }

    /// GLOBAL / STACK_GLOBAL: a name may be NAMED only
    /// if the allowlist carries it. Naming is not
    /// constructing and not calling — both are gated
    /// separately at NEWOBJ and REDUCE.
    fn push_global(&mut self, module: &str, name: &str) -> Result<(), FathomError> {
        let full = format!("{module}.{name}");
        if !is_nameable(&full) {
            return Err(unsupported(format!(
                "pickle names global {full}, which is outside the nameable allowlist"
            )));
        }
        self.stack.push(PickleValue::ClassRef(full));
        Ok(())
    }

    /// NEWOBJ / NEWOBJ_EX: construct a mirror value.
    /// Only mirror classes, only with empty arguments —
    /// Ren'Py's compiler pickles AST nodes exactly this
    /// way (state arrives separately, via BUILD).
    fn construct(&self, class: PickleValue, args: PickleValue) -> Result<PickleValue, FathomError> {
        let PickleValue::ClassRef(name) = class else {
            return Err(shape(format!(
                "NEWOBJ class is a {} value, not a class reference",
                value_kind(&class)
            )));
        };
        if !is_mirror_class(&name) {
            return Err(unsupported(format!(
                "pickle constructs {name}, which is outside the mirror class set"
            )));
        }
        match seq_items(&args) {
            Some(items) if items.is_empty() => {}
            _ => {
                return Err(unsupported(format!(
                    "NEWOBJ of {name} with constructor arguments is outside the proven set"
                )));
            }
        }
        if name == "renpy.revertable.RevertableDict" {
            return Ok(PickleValue::Dict(Rc::new(RefCell::new(Vec::new()))));
        }
        Ok(PickleValue::Object(Rc::new(RefCell::new(ObjectValue {
            name: short_class_name(&name),
            fields: Vec::new(),
            items: Vec::new(),
        }))))
    }

    /// REDUCE: exactly two callables are reducible, and
    /// both are data constructors the interpreter itself
    /// implements. Everything else — including mirror
    /// classes, which are constructed only via NEWOBJ —
    /// refuses with the callable named.
    fn reduce(&self, callable: PickleValue, args: PickleValue) -> Result<PickleValue, FathomError> {
        let PickleValue::ClassRef(name) = callable else {
            return Err(shape(format!(
                "REDUCE callable is a {} value, not a class reference",
                value_kind(&callable)
            )));
        };
        let Some(arguments) = seq_items(&args) else {
            return Err(shape("REDUCE arguments are not a sequence".to_string()));
        };
        match name.as_str() {
            "renpy.astsupport.PyExpr" => {
                // The compiler's reduction shape, proven
                // on all 11,446 corpus reductions:
                // (source, filename, line, int, int,
                // int). The source is the expression;
                // the rest is provenance, carried
                // uninterpreted.
                if arguments.len() != 6 {
                    return Err(shape(format!(
                        "PyExpr reduction takes {} arguments, expected 6",
                        arguments.len()
                    )));
                }
                let PickleValue::Str(source) = &arguments[0] else {
                    return Err(shape("PyExpr reduction source is not a string".to_string()));
                };
                match &arguments[1] {
                    PickleValue::Str(_) => {}
                    other => {
                        return Err(shape(format!(
                            "PyExpr reduction filename is a {} value",
                            value_kind(other)
                        )));
                    }
                }
                for argument in &arguments[2..] {
                    if !matches!(argument, PickleValue::Int(_)) {
                        return Err(shape(format!(
                            "PyExpr reduction tail holds a {} value, expected integers",
                            value_kind(argument)
                        )));
                    }
                }
                Ok(PickleValue::PyExpr(Rc::new(RefCell::new(PyExprValue {
                    source: source.clone(),
                    extra: arguments[1..].to_vec(),
                    attrs: Vec::new(),
                }))))
            }
            "collections.defaultdict" => {
                // The corpus's one defaultdict per slot:
                // deferred_parse_errors, a defaultdict of
                // list, optionally pre-filled from a dict.
                match arguments.len() {
                    1 => Ok(PickleValue::Dict(Rc::new(RefCell::new(Vec::new())))),
                    2 => match &arguments[1] {
                        PickleValue::Dict(pairs) => Ok(PickleValue::Dict(Rc::new(RefCell::new(
                            pairs.borrow().clone(),
                        )))),
                        other => Err(shape(format!(
                            "defaultdict fill argument is a {} value",
                            value_kind(other)
                        ))),
                    },
                    count => Err(shape(format!(
                        "defaultdict reduction takes {count} arguments, expected 1 or 2"
                    ))),
                }
            }
            other => Err(unsupported(format!(
                "pickle reduces via {other}, which is outside the two gated reductions"
            ))),
        }
    }
}

/// `renpy.ast.Label` → `Label`: mirror objects carry
/// the short class name the emitter dispatches on.
fn short_class_name(full: &str) -> String {
    full.rsplit('.').next().unwrap_or(full).to_string()
}

/// SETITEM / SETITEMS target mutation: onto a Dict's
/// pairs, or an Object's dict items.
fn insert_pair(
    target: &PickleValue,
    key: PickleValue,
    value: PickleValue,
) -> Result<(), FathomError> {
    match target {
        PickleValue::Dict(pairs) => pairs_insert(&mut pairs.borrow_mut(), key, value),
        PickleValue::Object(object) => pairs_insert(&mut object.borrow_mut().items, key, value),
        other => Err(shape(format!("SETITEM onto a {} value", value_kind(other)))),
    }
}

/// BUILD: apply a state value to the object beneath
/// it. Dict state merges into fields (Object), attrs
/// (PyExpr), or items (Dict). The standard two-tuple
/// form `(dict, dict)` / `(None, dict)` merges its
/// dict parts the same way. Any other tuple state is
/// stored verbatim under TUPLE_STATE_KEY — the PyCode
/// 7-tuple rides there, and its consumer validates
/// the shape.
fn apply_state(target: &PickleValue, state: PickleValue) -> Result<(), FathomError> {
    let dicts: Vec<Vec<(PickleValue, PickleValue)>> = match &state {
        PickleValue::Dict(_) => match value_pairs(&state) {
            Some(pairs) => vec![pairs],
            None => Vec::new(),
        },
        PickleValue::Tuple(items) => {
            let mut found = Vec::new();
            let mut verbatim = false;
            for item in items {
                match item {
                    PickleValue::None => {}
                    PickleValue::Dict(_) => {
                        if let Some(pairs) = value_pairs(item) {
                            found.push(pairs);
                        }
                    }
                    _ => verbatim = true,
                }
            }
            if verbatim {
                match target {
                    PickleValue::Object(object) => {
                        let mut object = object.borrow_mut();
                        if let Some(slot) = object
                            .fields
                            .iter_mut()
                            .find(|(name, _)| name == TUPLE_STATE_KEY)
                        {
                            slot.1 = state;
                        } else {
                            object.fields.push((TUPLE_STATE_KEY.to_string(), state));
                        }
                        return Ok(());
                    }
                    other => {
                        return Err(shape(format!(
                            "BUILD tuple state onto a {} value",
                            value_kind(other)
                        )));
                    }
                }
            }
            found
        }
        other => {
            return Err(shape(format!(
                "BUILD state is a {} value",
                value_kind(other)
            )));
        }
    };
    for pairs in dicts {
        for (key, value) in pairs {
            let PickleValue::Str(key) = key else {
                return Err(shape("BUILD state key is not a string".to_string()));
            };
            match target {
                PickleValue::Object(object) => {
                    let mut object = object.borrow_mut();
                    // Field state is a name-keyed pair
                    // list; replace in place by name.
                    if let Some(slot) = object.fields.iter_mut().find(|(name, _)| *name == key) {
                        slot.1 = value;
                    } else {
                        object.fields.push((key, value));
                    }
                }
                PickleValue::PyExpr(expr) => {
                    let mut expr = expr.borrow_mut();
                    if let Some(slot) = expr.attrs.iter_mut().find(|(name, _)| *name == key) {
                        slot.1 = value;
                    } else {
                        expr.attrs.push((key, value));
                    }
                }
                PickleValue::Dict(dict) => {
                    pairs_insert(&mut dict.borrow_mut(), PickleValue::Str(key), value)?;
                }
                other => {
                    return Err(shape(format!(
                        "BUILD dict state onto a {} value",
                        value_kind(other)
                    )));
                }
            }
        }
    }
    Ok(())
}

fn line_text(bytes: &[u8]) -> Result<String, FathomError> {
    decode_utf8(bytes)
}

fn decode_utf8(bytes: &[u8]) -> Result<String, FathomError> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| mismatch("pickle string operand is not valid UTF-8".to_string()))
}

fn parse_int(text: &str) -> Result<i64, FathomError> {
    text.trim()
        .parse::<i64>()
        .map_err(|_| shape(format!("bad integer operand {text:?}")))
}

/// Two's-complement little-endian long decode (LONG1 /
/// LONG4 payloads).
fn decode_long(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let mut value: i128 = 0;
    for (index, byte) in bytes.iter().enumerate() {
        value |= i128::from(*byte) << (8 * index);
    }
    if bytes[bytes.len() - 1] & 0x80 != 0 {
        value -= 1i128 << (8 * bytes.len());
    }
    value.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

// ----------------------------------------------------------------
// The RPC2 container.
// ----------------------------------------------------------------

struct SlotData {
    slot: u32,
    bytes: Vec<u8>,
}

/// Parse the container: the `RENPY RPC2` magic, then
/// (slot, offset, length) u32-LE triples terminated by
/// slot 0, then each slot's zlib stream inflated under
/// RPYC_SLOT_BYTES_MAX. A bare zlib stream with no
/// RPC2 header is the pre-RPC2 RPYC1 layout and
/// refuses with that bound named.
fn parse_container(bytes: &[u8]) -> Result<Vec<SlotData>, FathomError> {
    const MAGIC: &[u8] = b"RENPY RPC2";
    if !bytes.starts_with(MAGIC) {
        if bytes.first() == Some(&0x78) {
            return Err(unsupported(
                "pre-RPC2 rpyc (bare zlib stream, the RPYC1 layout) is outside the proven bound"
                    .to_string(),
            ));
        }
        return Err(mismatch(
            "target does not start with the RENPY RPC2 container magic".to_string(),
        ));
    }
    let mut pos = MAGIC.len();
    let mut table: Vec<(u32, u32, u32)> = Vec::new();
    loop {
        let read_u32 = |at: usize| -> Result<u32, FathomError> {
            bytes
                .get(at..at + 4)
                .map(|slice| u32::from_le_bytes(slice.try_into().expect("4 bytes")))
                .ok_or_else(|| mismatch("rpyc slot table runs past the file".to_string()))
        };
        let slot = read_u32(pos)?;
        let offset = read_u32(pos + 4)?;
        let length = read_u32(pos + 8)?;
        pos += 12;
        if slot == 0 {
            break;
        }
        table.push((slot, offset, length));
        if table.len() > 16 {
            return Err(shape("rpyc slot table names over 16 slots".to_string()));
        }
    }
    let mut slots = Vec::with_capacity(table.len());
    for (slot, offset, length) in table {
        let start = offset as usize;
        let end = start
            .checked_add(length as usize)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| {
                mismatch(format!(
                    "rpyc slot {slot} range {start}.. runs past the file"
                ))
            })?;
        let mut decoder = flate2::read::ZlibDecoder::new(&bytes[start..end]);
        let mut inflated = Vec::new();
        decoder
            .by_ref()
            .take((RPYC_SLOT_BYTES_MAX + 1) as u64)
            .read_to_end(&mut inflated)
            .map_err(|error| {
                mismatch(format!(
                    "rpyc slot {slot} is not a valid zlib stream: {error}"
                ))
            })?;
        if inflated.len() > RPYC_SLOT_BYTES_MAX {
            return Err(resource(format!(
                "rpyc slot {slot} inflates past RPYC_SLOT_BYTES_MAX ({RPYC_SLOT_BYTES_MAX})"
            )));
        }
        slots.push(SlotData {
            slot,
            bytes: inflated,
        });
    }
    Ok(slots)
}

// ----------------------------------------------------------------
// Root shape and PyCode state.
// ----------------------------------------------------------------

struct RootShape {
    /// The `version` integer of the data dict
    /// (5003000 across the corpus), when present.
    version: Option<i64>,
    statements: Vec<Rc<RefCell<ObjectValue>>>,
}

/// The root of a slot pickle is the two-tuple
/// (data dict, statement list). Anything else is not
/// a script slot this rung reads.
fn shape_root(value: &PickleValue) -> Result<RootShape, FathomError> {
    let Some(items) = seq_items(value) else {
        return Err(shape(format!(
            "rpyc root is a {} value, not the (data, statements) pair",
            value_kind(value)
        )));
    };
    if items.len() != 2 {
        return Err(shape(format!(
            "rpyc root carries {} elements, expected (data, statements)",
            items.len()
        )));
    }
    let version = match &items[0] {
        PickleValue::Dict(pairs) => {
            match pairs_get(&pairs.borrow(), &DictKey::Str("version".to_string())) {
                Some(PickleValue::Int(version)) => Some(*version),
                _ => None,
            }
        }
        other => {
            return Err(shape(format!(
                "rpyc data element is a {} value, not a dict",
                value_kind(other)
            )));
        }
    };
    let Some(statements) = seq_items(&items[1]) else {
        return Err(shape(
            "rpyc statements element is not a sequence".to_string(),
        ));
    };
    let mut shaped = Vec::with_capacity(statements.len());
    for statement in &statements {
        match statement {
            PickleValue::Object(object) => shaped.push(object.clone()),
            other => {
                return Err(shape(format!(
                    "rpyc statement list holds a {} value",
                    value_kind(other)
                )));
            }
        }
    }
    Ok(RootShape {
        version,
        statements: shaped,
    })
}

/// The decoded payload of a PyCode mirror. The state
/// is a seven-tuple whose first element is a state
/// version: the corpus carries version 1 uniformly,
/// and any other version refuses with itself named —
/// the field meanings are version-bound. Only the
/// source element is materialized; the rest of the
/// tuple is shape-checked (seven elements, version 1)
/// but not decoded.
struct PyCodeParts {
    source: String,
}

fn pycode_parts(object: &ObjectValue) -> Result<PyCodeParts, FathomError> {
    let state = field(object, TUPLE_STATE_KEY)
        .ok_or_else(|| shape(format!("PyCode in {} carries no tuple state", object.name)))?;
    let Some(items) = seq_items(&state) else {
        return Err(shape("PyCode state is not a tuple".to_string()));
    };
    if items.len() != 7 {
        return Err(shape(format!(
            "PyCode state carries {} elements, expected 7",
            items.len()
        )));
    }
    let version = match &items[0] {
        PickleValue::Int(version) => *version,
        other => {
            return Err(shape(format!(
                "PyCode state version is a {} value",
                value_kind(other)
            )));
        }
    };
    if version != 1 {
        return Err(unsupported(format!(
            "PyCode state version {version} is outside the proven bound (1)"
        )));
    }
    let source = expr_text(&items[1])
        .ok_or_else(|| shape("PyCode source element is not an expression".to_string()))?;
    Ok(PyCodeParts { source })
}

// ----------------------------------------------------------------
// Census: the structural fingerprint the ground-truth
// comparison runs on.
// ----------------------------------------------------------------

/// Fields the structural payload walk descends. The
/// walk deliberately never follows derived or
/// back-reference fields (a Menu's statement_start,
/// a node's prepared/analysis caches): those are
/// compiler artefacts, not script structure, and one
/// of them is a back-reference that would double-count
/// its statement.
const STRUCTURAL_FIELDS: &[&str] = &[
    "atl",
    "block",
    "children",
    "entries",
    "handlers",
    "items",
    "screen",
    "statements",
];

#[derive(Default)]
struct Census {
    classes: BTreeMap<String, usize>,
    labels: Vec<String>,
    say_what: Vec<String>,
    menu_captions: Vec<String>,
    jump_targets: Vec<String>,
    call_targets: Vec<String>,
    define_names: Vec<String>,
    default_names: Vec<String>,
    image_names: Vec<String>,
    user_lines: Vec<String>,
    pycode_count: usize,
    pycode_digest: Sha256,
}

impl Census {
    fn gather(statements: &[Rc<RefCell<ObjectValue>>]) -> Result<Census, FathomError> {
        let mut census = Census::default();
        let mut visited: HashSet<usize> = HashSet::new();
        let mut steps: usize = 0;
        for statement in statements {
            census.walk_all(
                &PickleValue::Object(statement.clone()),
                &mut visited,
                &mut steps,
            )?;
        }
        let values: Vec<PickleValue> = statements
            .iter()
            .map(|object| PickleValue::Object(object.clone()))
            .collect();
        census.walk_structure(&values, 0)?;
        Ok(census)
    }

    /// Histogram walk: every distinct constructed
    /// object counted once (shared subobjects are one
    /// object), every PyCode's source folded into the
    /// digest. Follows ALL fields — this is a census of
    /// what was built, not of what it means.
    fn walk_all(
        &mut self,
        value: &PickleValue,
        visited: &mut HashSet<usize>,
        steps: &mut usize,
    ) -> Result<(), FathomError> {
        *steps += 1;
        if *steps > RPYC_PICKLE_NODES_MAX * 4 {
            return Err(resource("census walk exceeds its step budget".to_string()));
        }
        match value {
            PickleValue::Object(object) => {
                let ptr = Rc::as_ptr(object) as usize;
                if !visited.insert(ptr) {
                    return Ok(());
                }
                let object = object.borrow();
                *self.classes.entry(object.name.clone()).or_insert(0) += 1;
                if object.name == "PyCode" {
                    let parts = pycode_parts(&object)?;
                    self.pycode_count += 1;
                    self.pycode_digest.update(parts.source.as_bytes());
                    self.pycode_digest.update(b"\n");
                }
                let children: Vec<PickleValue> = object
                    .fields
                    .iter()
                    .map(|(_, value)| value.clone())
                    .chain(
                        object
                            .items
                            .iter()
                            .flat_map(|(key, value)| [key.clone(), value.clone()]),
                    )
                    .collect();
                drop(object);
                for child in &children {
                    self.walk_all(child, visited, steps)?;
                }
                Ok(())
            }
            PickleValue::List(items) => {
                let items = items.borrow().clone();
                for item in &items {
                    self.walk_all(item, visited, steps)?;
                }
                Ok(())
            }
            PickleValue::Tuple(items) => {
                for item in items {
                    self.walk_all(item, visited, steps)?;
                }
                Ok(())
            }
            PickleValue::Dict(pairs) => {
                let pairs = pairs.borrow().clone();
                for (key, value) in &pairs {
                    self.walk_all(key, visited, steps)?;
                    self.walk_all(value, visited, steps)?;
                }
                Ok(())
            }
            PickleValue::Set(items) => {
                let items = items.borrow().clone();
                for item in &items {
                    self.walk_all(item, visited, steps)?;
                }
                Ok(())
            }
            PickleValue::PyExpr(expr) => {
                let expr = expr.borrow();
                let children: Vec<PickleValue> = expr
                    .extra
                    .iter()
                    .cloned()
                    .chain(expr.attrs.iter().map(|(_, value)| value.clone()))
                    .collect();
                drop(expr);
                for child in &children {
                    self.walk_all(child, visited, steps)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Structural payload walk: extract the ordered
    /// script facts (labels, dialogue, menu captions,
    /// jump/call targets, definition and image names,
    /// user statements), descending only
    /// STRUCTURAL_FIELDS. Shared blocks are visited
    /// once per occurrence — structure is positional.
    fn walk_structure(&mut self, values: &[PickleValue], depth: usize) -> Result<(), FathomError> {
        if depth > WALK_DEPTH_MAX {
            return Err(shape(format!(
                "statement nesting deeper than {WALK_DEPTH_MAX}"
            )));
        }
        for value in values {
            match value {
                PickleValue::Object(object) => {
                    let object = object.borrow();
                    self.record_payload(&object);
                    if object.name == "Menu" {
                        // Menu captions are recorded in
                        // source order: each item's
                        // caption is a payload of the
                        // item tuple (recorded by
                        // record_payload), and the item's
                        // block is descended before the
                        // next item — the generic descent
                        // below would record every caption
                        // before any block, scrambling
                        // nested menus. The "items" field
                        // is therefore walked here, item
                        // by item, not by the field loop.
                        let items = field_seq(&object, "items").unwrap_or_default();
                        let mut rest: Vec<PickleValue> = Vec::new();
                        for (name, field_value) in &object.fields {
                            if name != "items" && STRUCTURAL_FIELDS.contains(&name.as_str()) {
                                rest.push(field_value.clone());
                            }
                        }
                        drop(object);
                        for item in &items {
                            if let Some(parts) = seq_items(item)
                                && parts.len() == 3
                            {
                                if let PickleValue::Str(caption) = &parts[0] {
                                    self.menu_captions.push(caption.clone());
                                }
                                let block = seq_items(&parts[2]).unwrap_or_default();
                                self.walk_structure(&block, depth + 1)?;
                            }
                        }
                        self.walk_structure(&rest, depth + 1)?;
                        continue;
                    }
                    let mut children: Vec<PickleValue> = Vec::new();
                    for (name, field_value) in &object.fields {
                        if STRUCTURAL_FIELDS.contains(&name.as_str()) {
                            children.push(field_value.clone());
                        }
                    }
                    drop(object);
                    self.walk_structure(&children, depth + 1)?;
                }
                PickleValue::List(items) => {
                    let items = items.borrow().clone();
                    self.walk_structure(&items, depth + 1)?;
                }
                PickleValue::Tuple(items) => {
                    self.walk_structure(items, depth + 1)?;
                }
                PickleValue::Dict(pairs) => {
                    let pairs = pairs.borrow().clone();
                    let values: Vec<PickleValue> =
                        pairs.into_iter().map(|(_, value)| value).collect();
                    self.walk_structure(&values, depth + 1)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn record_payload(&mut self, object: &ObjectValue) {
        match object.name.as_str() {
            "Label" => {
                if let Some(name) = field_str(object, "_name").or_else(|| field_str(object, "name"))
                {
                    self.labels.push(name.to_string());
                }
            }
            "Say" | "TranslateSay" => {
                if let Some(what) = field_str(object, "what") {
                    self.say_what.push(what.to_string());
                }
            }
            // Menu captions are recorded by the walk
            // itself (source order across nested menus),
            // not here.
            "Jump" => {
                let target = field_str(object, "target")
                    .map(str::to_string)
                    .or_else(|| field_expr(object, "target"));
                if let Some(target) = target {
                    self.jump_targets.push(target);
                }
            }
            "Call" => {
                let target = field_str(object, "label")
                    .map(str::to_string)
                    .or_else(|| field_expr(object, "label"));
                if let Some(target) = target {
                    self.call_targets.push(target);
                }
            }
            "Define" => self.define_names.push(definition_name(object)),
            "Default" => self.default_names.push(definition_name(object)),
            "Image" => {
                if let Some(parts) = field(object, "imgname").and_then(|v| seq_items(&v)) {
                    let name = parts
                        .iter()
                        .filter_map(|part| match part {
                            PickleValue::Str(text) => Some(text.clone()),
                            _ => None,
                        })
                        .collect::<Vec<String>>()
                        .join(" ");
                    self.image_names.push(name);
                }
            }
            "UserStatement" => {
                if let Some(line) = field_str(object, "line") {
                    self.user_lines.push(line.trim().to_string());
                }
            }
            _ => {}
        }
    }
}

fn census_json(census: &Census, file_name: &str, slot2: Option<&Census>) -> Value {
    let classes: serde_json::Map<String, Value> = census
        .classes
        .iter()
        .map(|(name, count)| (name.clone(), json!(count)))
        .collect();
    let digest = census.pycode_digest.clone().finalize();
    let mut document = json!({
        "call_targets": census.call_targets,
        "classes": classes,
        "default_names": census.default_names,
        "define_names": census.define_names,
        "file": file_name,
        "image_names": census.image_names,
        "jump_targets": census.jump_targets,
        "labels": census.labels,
        "menu_captions": census.menu_captions,
        "pycode_count": census.pycode_count,
        "pycode_sha256": hex_bytes(&digest),
        "say_what": census.say_what,
        "user_lines": census.user_lines,
    });
    if let Some(slot2) = slot2 {
        let slot2_classes: serde_json::Map<String, Value> = slot2
            .classes
            .iter()
            .map(|(name, count)| (name.clone(), json!(count)))
            .collect();
        let slot2_digest = slot2.pycode_digest.clone().finalize();
        document["slot2"] = json!({
            "classes": slot2_classes,
            "pycode_count": slot2.pycode_count,
            "pycode_sha256": hex_bytes(&slot2_digest),
        });
    }
    document
}

// ----------------------------------------------------------------
// Emission: mirror statements back to Ren'Py source.
// Structural reconstruction — see the honesty contract
// in the module docs.
// ----------------------------------------------------------------

fn indent_of(level: usize) -> String {
    "    ".repeat(level)
}

/// Quote a dialogue string as a Ren'Py double-quoted
/// literal. Escaping is exact; quote *style* is a
/// formatting choice (the original style is not
/// recoverable from the compiled form).
fn quote_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// The PyCode parts of a node's `code` field, when the
/// field holds a PyCode mirror.
fn pycode_of(object: &ObjectValue) -> Result<Option<PyCodeParts>, FathomError> {
    match field_object(object, "code") {
        Some(code) => {
            let code = code.borrow();
            if code.name != "PyCode" {
                return Ok(None);
            }
            Ok(Some(pycode_parts(&code)?))
        }
        None => Ok(None),
    }
}

/// True when a PyCode source is a block body (stored
/// with a leading newline, or multi-line) rather than
/// a one-line `$` statement.
fn is_block_form(source: &str) -> bool {
    source.starts_with('\n') || source.contains('\n')
}

/// Emit a Python block body: strip the one leading
/// newline the compiler stored, keep the body's own
/// relative indentation, prefix the current indent.
fn emit_python_body(source: &str, indent: usize, out: &mut Vec<String>) {
    let body = source.strip_prefix('\n').unwrap_or(source);
    if body.trim().is_empty() {
        out.push(format!("{}pass", indent_of(indent)));
        return;
    }
    for line in body.lines() {
        if line.is_empty() {
            out.push(String::new());
        } else {
            out.push(format!("{}{line}", indent_of(indent)));
        }
    }
}

/// A `python` statement (or the body of an
/// `init python`): one-line sources take the `$` form,
/// block sources the `python:` form — the same
/// distinction the stored source shape carries.
fn emit_python_node(
    object: &ObjectValue,
    indent: usize,
    out: &mut Vec<String>,
    init_form: bool,
) -> Result<(), FathomError> {
    let Some(parts) = pycode_of(object)? else {
        return Err(shape("Python node carries no PyCode".to_string()));
    };
    let hide = field_bool(object, "hide") == Some(true);
    if is_block_form(&parts.source) {
        let mut header = if init_form {
            "init python".to_string()
        } else {
            "python".to_string()
        };
        if hide {
            header.push_str(" hide");
        }
        if let Some(store) = field_str(object, "store") {
            header.push_str(&format!(" in {store}"));
        }
        out.push(format!("{}{header}:", indent_of(indent)));
        emit_python_body(&parts.source, indent + 1, out);
    } else if init_form {
        out.push(format!("{}init:", indent_of(indent)));
        out.push(format!(
            "{}$ {}",
            indent_of(indent + 1),
            parts.source.trim()
        ));
    } else {
        out.push(format!("{}$ {}", indent_of(indent), parts.source.trim()));
    }
    Ok(())
}

/// Format a Signature mirror as a parameter list
/// (parentheses included; empty when there is no
/// Signature at all).
fn format_signature(object: &ObjectValue, key: &str) -> Result<String, FathomError> {
    let Some(signature) = field_object(object, key) else {
        return Ok(String::new());
    };
    let signature = signature.borrow();
    let mut parts: Vec<String> = Vec::new();
    let mut star_emitted = false;
    if let Some(parameters) = field_seq(&signature, "parameters") {
        for parameter in &parameters {
            let PickleValue::Object(parameter) = parameter else {
                continue;
            };
            let parameter = parameter.borrow();
            let name = field_str(&parameter, "name").unwrap_or("");
            // Parameter kinds follow inspect.Parameter:
            // 0 positional-only, 1 positional-or-keyword,
            // 2 var-positional, 3 keyword-only,
            // 4 var-keyword.
            let kind = field_int(&parameter, "kind").unwrap_or(1);
            let mut text = match kind {
                2 => format!("*{name}"),
                4 => format!("**{name}"),
                3 => {
                    if !star_emitted {
                        star_emitted = true;
                        parts.push("*".to_string());
                    }
                    name.to_string()
                }
                _ => name.to_string(),
            };
            if kind == 2 {
                star_emitted = true;
            }
            if let Some(default) = field(&parameter, "default")
                && let Some(source) = expr_text(&default)
            {
                text.push_str(&format!("={source}"));
            }
            parts.push(text);
        }
    }
    Ok(format!("({})", parts.join(", ")))
}

/// Format an ArgumentInfo mirror as a call argument
/// list (parentheses included).
fn format_arguments(object: &ObjectValue, key: &str) -> Result<String, FathomError> {
    let Some(info) = field_object(object, key) else {
        return Ok(String::new());
    };
    let info = info.borrow();
    let starred: Vec<i64> = field_seq(&info, "starred_indexes")
        .unwrap_or_default()
        .iter()
        .filter_map(|value| match value {
            PickleValue::Int(index) => Some(*index),
            _ => None,
        })
        .collect();
    let double_starred: Vec<i64> = field_seq(&info, "doublestarred_indexes")
        .unwrap_or_default()
        .iter()
        .filter_map(|value| match value {
            PickleValue::Int(index) => Some(*index),
            _ => None,
        })
        .collect();
    let mut parts: Vec<String> = Vec::new();
    if let Some(arguments) = field_seq(&info, "arguments") {
        for (index, argument) in arguments.iter().enumerate() {
            let Some(pair) = seq_items(argument) else {
                continue;
            };
            if pair.len() != 2 {
                continue;
            }
            let Some(source) = expr_text(&pair[1]) else {
                continue;
            };
            let prefix = if double_starred.contains(&(index as i64)) {
                "**"
            } else if starred.contains(&(index as i64)) {
                "*"
            } else {
                ""
            };
            match &pair[0] {
                PickleValue::Str(name) => parts.push(format!("{prefix}{name}={source}")),
                _ => parts.push(format!("{prefix}{source}")),
            }
        }
    }
    Ok(format!("({})", parts.join(", ")))
}

/// The full dotted name of a Define/Default: the
/// `store` field names the store the parser bound the
/// definition to; the default store contributes no
/// prefix.
fn definition_name(object: &ObjectValue) -> String {
    let varname = field_str(object, "varname").unwrap_or("");
    match field_str(object, "store") {
        None | Some("store") => varname.to_string(),
        Some(store) => {
            let trimmed = store.strip_prefix("store.").unwrap_or(store);
            if trimmed.is_empty() {
                varname.to_string()
            } else {
                format!("{trimmed}.{varname}")
            }
        }
    }
}

/// The `scene`/`show`/`hide` line for an imspec:
/// (name parts, expression, tag, at list, zorder,
/// behind) plus the node's own `layer` field.
fn emit_imspec(
    keyword: &str,
    object: &ObjectValue,
    indent: usize,
    out: &mut Vec<String>,
) -> Result<(), FathomError> {
    let imspec = field_seq(object, "imspec")
        .ok_or_else(|| shape(format!("{} node carries no imspec", object.name)))?;
    if imspec.len() != 7 {
        return Err(shape(format!(
            "imspec carries {} elements, expected 7",
            imspec.len()
        )));
    }
    let name = match &imspec[1] {
        PickleValue::PyExpr(_) | PickleValue::Str(_) => expr_text(&imspec[1]).unwrap_or_default(),
        _ => match seq_items(&imspec[0]) {
            Some(parts) => parts
                .iter()
                .filter_map(|part| match part {
                    PickleValue::Str(text) => Some(text.clone()),
                    _ => None,
                })
                .collect::<Vec<String>>()
                .join(" "),
            None => String::new(),
        },
    };
    let mut line = format!("{}{keyword} {name}", indent_of(indent));
    if let Some(at_list) = seq_items(&imspec[3]) {
        let exprs: Vec<String> = at_list.iter().filter_map(expr_text).collect();
        if !exprs.is_empty() {
            line.push_str(&format!(" at {}", exprs.join(", ")));
        }
    }
    if let PickleValue::Str(tag) = &imspec[2] {
        line.push_str(&format!(" as {tag}"));
    }
    if let Some(layer) = field_str(object, "layer") {
        line.push_str(&format!(" onlayer {layer}"));
    }
    if let Some(zorder) = expr_text(&imspec[4]) {
        line.push_str(&format!(" zorder {zorder}"));
    }
    if let Some(behind) = seq_items(&imspec[5]) {
        let names: Vec<String> = behind
            .iter()
            .filter_map(|part| match part {
                PickleValue::Str(text) => Some(text.clone()),
                _ => None,
            })
            .collect();
        if !names.is_empty() {
            line.push_str(&format!(" behind {}", names.join(", ")));
        }
    }
    out.push(line);
    Ok(())
}

/// One ATL block (a RawBlock mirror) at `indent`.
fn emit_atl(
    object: &ObjectValue,
    indent: usize,
    out: &mut Vec<String>,
    depth: usize,
) -> Result<(), FathomError> {
    if depth > WALK_DEPTH_MAX {
        return Err(shape(format!("ATL nesting deeper than {WALK_DEPTH_MAX}")));
    }
    let statements = field_seq(object, "statements").unwrap_or_default();
    for statement in &statements {
        let PickleValue::Object(node) = statement else {
            continue;
        };
        let node = node.borrow();
        match node.name.as_str() {
            "RawMultipurpose" => {
                out.push(format!("{}{}", indent_of(indent), atl_multipurpose(&node)?));
            }
            "RawRepeat" => {
                let line = match field_int(&node, "repeats") {
                    Some(count) => format!("repeat {count}"),
                    None => "repeat".to_string(),
                };
                out.push(format!("{}{line}", indent_of(indent)));
            }
            "RawOn" => {
                let handlers = field(&node, "handlers")
                    .and_then(|value| value_pairs(&value))
                    .unwrap_or_default();
                for (action, block) in &handlers {
                    let PickleValue::Str(action) = action else {
                        continue;
                    };
                    out.push(format!("{}on {action}:", indent_of(indent)));
                    if let PickleValue::Object(block) = block {
                        emit_atl(&block.borrow(), indent + 1, out, depth + 1)?;
                    }
                }
            }
            "RawBlock" => {
                out.push(format!("{}block:", indent_of(indent)));
                emit_atl(&node, indent + 1, out, depth + 1)?;
            }
            "RawChild" => {
                // The corpus-proven shape: a `children`
                // list of RawBlocks under a `contains:`
                // header.
                if let Some(children) = field_seq(&node, "children") {
                    out.push(format!("{}contains:", indent_of(indent)));
                    for child in &children {
                        if let PickleValue::Object(child) = child {
                            emit_atl(&child.borrow(), indent + 1, out, depth + 1)?;
                        }
                    }
                } else if let Some(child) = field_object(&node, "child") {
                    out.push(format!("{}contains:", indent_of(indent)));
                    emit_atl(&child.borrow(), indent + 1, out, depth + 1)?;
                } else if let Some(source) = field_expr(&node, "child") {
                    out.push(format!("{}{source}", indent_of(indent)));
                } else {
                    return Err(shape(
                        "RawChild carries neither a block nor an expression".to_string(),
                    ));
                }
            }
            other => {
                return Err(shape(format!(
                    "ATL statement {other} is outside the emitter's proven set"
                )));
            }
        }
    }
    Ok(())
}

/// One RawMultipurpose line: [warper] [duration]
/// property/expression terms, or `pause <duration>`
/// when nothing else is present.
fn atl_multipurpose(node: &ObjectValue) -> Result<String, FathomError> {
    if let Some(circles) = field_int(node, "circles")
        && circles != 0
    {
        return Err(shape(
            "RawMultipurpose circular motion is outside the emitter's proven set".to_string(),
        ));
    }
    let warper = field_str(node, "warper").map(str::to_string);
    let duration = field(node, "duration")
        .and_then(|value| expr_text(&value))
        .unwrap_or_else(|| "0".to_string());
    let properties = field_seq(node, "properties").unwrap_or_default();
    let expressions = field_seq(node, "expressions").unwrap_or_default();
    if warper.is_none() && properties.is_empty() && expressions.is_empty() {
        return Ok(format!("pause {duration}"));
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(warper) = &warper {
        parts.push(warper.clone());
        parts.push(duration.clone());
    } else if duration != "0" {
        parts.push(duration.clone());
    }
    for property in &properties {
        if let Some(pair) = seq_items(property)
            && pair.len() == 2
            && let (PickleValue::Str(name), Some(source)) = (&pair[0], expr_text(&pair[1]))
        {
            parts.push(format!("{name} {source}"));
            continue;
        }
        if let Some(source) = expr_text(property) {
            parts.push(source);
        }
    }
    for expression in &expressions {
        if let Some(source) = expr_text(expression) {
            parts.push(source);
        }
    }
    Ok(parts.join(" "))
}

/// One screen-language node list (an SLScreen's or a
/// displayable's children) at `indent`.
fn emit_sl(
    nodes: &[PickleValue],
    indent: usize,
    out: &mut Vec<String>,
    depth: usize,
) -> Result<(), FathomError> {
    if depth > WALK_DEPTH_MAX {
        return Err(shape(format!(
            "screen nesting deeper than {WALK_DEPTH_MAX}"
        )));
    }
    for value in nodes {
        let PickleValue::Object(node) = value else {
            continue;
        };
        let node = node.borrow();
        match node.name.as_str() {
            "SLDisplayable" => {
                let name = field_str(&node, "name").unwrap_or("").to_string();
                let mut line = format!("{}{name}", indent_of(indent));
                if let Some(positional) = field_seq(&node, "positional") {
                    for argument in &positional {
                        if let Some(source) = expr_text(argument) {
                            line.push_str(&format!(" {source}"));
                        }
                    }
                }
                let keyword = field_seq(&node, "keyword").unwrap_or_default();
                let children = field_seq(&node, "children").unwrap_or_default();
                if keyword.is_empty() && children.is_empty() {
                    out.push(line);
                } else {
                    out.push(format!("{line}:"));
                    emit_sl_keywords(&keyword, indent + 1, out);
                    emit_sl(&children, indent + 1, out, depth + 1)?;
                }
            }
            "SLBlock" => {
                let keyword = field_seq(&node, "keyword").unwrap_or_default();
                emit_sl_keywords(&keyword, indent, out);
                let children = field_seq(&node, "children").unwrap_or_default();
                emit_sl(&children, indent, out, depth + 1)?;
            }
            "SLIf" => {
                emit_sl_if(&node, indent, out, depth)?;
            }
            "SLPython" => {
                emit_python_node(&node, indent, out, false)?;
            }
            "SLUse" => {
                let target = field(&node, "target")
                    .and_then(|value| expr_text(&value))
                    .unwrap_or_default();
                let mut line = format!("{}use {target}", indent_of(indent));
                line.push_str(&format_arguments(&node, "args")?);
                if let Some(id) = field_str(&node, "id") {
                    line.push_str(&format!(" id {}", quote_text(id)));
                }
                let block = field_seq(&node, "block").unwrap_or_default();
                if block.is_empty() {
                    out.push(line);
                } else {
                    out.push(format!("{line}:"));
                    emit_sl(&block, indent + 1, out, depth + 1)?;
                }
            }
            "SLFor" => {
                let variable = field_str(&node, "variable").unwrap_or("");
                let expression = field_expr(&node, "expression").unwrap_or_default();
                let header = match field_expr(&node, "index_expression") {
                    Some(index) => format!("for {index}, {variable} in {expression}:"),
                    None => format!("for {variable} in {expression}:"),
                };
                out.push(format!("{}{header}", indent_of(indent)));
                let children = field_seq(&node, "children").unwrap_or_default();
                emit_sl(&children, indent + 1, out, depth + 1)?;
            }
            "SLDefault" => {
                let variable = field_str(&node, "variable").unwrap_or("");
                let expression = field_expr(&node, "expression").unwrap_or_default();
                out.push(format!(
                    "{}default {variable} = {expression}",
                    indent_of(indent)
                ));
            }
            "SLTransclude" => {
                out.push(format!("{}transclude", indent_of(indent)));
            }
            other => {
                return Err(shape(format!(
                    "screen statement {other} is outside the emitter's proven set"
                )));
            }
        }
    }
    Ok(())
}

/// Screen-language keyword pairs as property lines.
fn emit_sl_keywords(keyword: &[PickleValue], indent: usize, out: &mut Vec<String>) {
    for pair in keyword {
        if let Some(parts) = seq_items(pair)
            && parts.len() == 2
            && let (PickleValue::Str(name), Some(source)) = (&parts[0], expr_text(&parts[1]))
        {
            out.push(format!("{}{name} {source}", indent_of(indent)));
        }
    }
}

fn emit_sl_if(
    node: &ObjectValue,
    indent: usize,
    out: &mut Vec<String>,
    depth: usize,
) -> Result<(), FathomError> {
    let entries = field_seq(node, "entries").unwrap_or_default();
    for (index, entry) in entries.iter().enumerate() {
        let Some(parts) = seq_items(entry) else {
            continue;
        };
        if parts.len() != 2 {
            continue;
        }
        let condition = expr_text(&parts[0]);
        let is_else = matches!(condition.as_deref(), None | Some("True"));
        let header = if index == 0 {
            format!("if {}:", condition.clone().unwrap_or_default())
        } else if is_else {
            "else:".to_string()
        } else {
            format!("elif {}:", condition.clone().unwrap_or_default())
        };
        out.push(format!("{}{header}", indent_of(indent)));
        // An SLIf entry's block is an SLBlock mirror,
        // not a bare list: hand it to emit_sl whole
        // (the SLBlock arm is transparent) when it is
        // an object, or walk its items when it is a
        // sequence.
        match &parts[1] {
            PickleValue::Object(_) => {
                emit_sl(std::slice::from_ref(&parts[1]), indent + 1, out, depth + 1)?;
            }
            block => {
                let children = seq_items(block).unwrap_or_default();
                emit_sl(&children, indent + 1, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

/// A `screen` statement from its SLScreen mirror.
fn emit_screen(
    object: &ObjectValue,
    indent: usize,
    out: &mut Vec<String>,
    depth: usize,
) -> Result<(), FathomError> {
    let Some(screen) = field_object(object, "screen") else {
        return Err(shape("Screen node carries no SLScreen".to_string()));
    };
    let screen = screen.borrow();
    let name = field_str(&screen, "name").unwrap_or("");
    let params = format_signature(&screen, "parameters")?;
    out.push(format!("{}screen {name}{params}:", indent_of(indent)));
    let keyword = field_seq(&screen, "keyword").unwrap_or_default();
    emit_sl_keywords(&keyword, indent + 1, out);
    let children = field_seq(&screen, "children").unwrap_or_default();
    emit_sl(&children, indent + 1, out, depth + 1)?;
    Ok(())
}

/// A `style` statement.
fn emit_style(
    object: &ObjectValue,
    indent: usize,
    out: &mut Vec<String>,
) -> Result<(), FathomError> {
    let name = field_str(object, "style_name").unwrap_or("");
    let mut header = format!("{}style {name}", indent_of(indent));
    if let Some(parent) = field_str(object, "parent") {
        header.push_str(&format!(" is {parent}"));
    }
    if let Some(variant) = field_str(object, "variant") {
        header.push_str(&format!("[{variant}]"));
    }
    out.push(format!("{header}:"));
    if field_bool(object, "clear") == Some(true) {
        out.push(format!("{}clear", indent_of(indent + 1)));
    }
    if let Some(properties) = field(object, "properties").and_then(|v| value_pairs(&v)) {
        for (key, value) in &properties {
            let PickleValue::Str(property) = key else {
                continue;
            };
            let rendered = match value {
                PickleValue::PyExpr(_) | PickleValue::Str(_) => {
                    expr_text(value).unwrap_or_default()
                }
                PickleValue::Int(number) => number.to_string(),
                PickleValue::Float(number) => number.to_string(),
                PickleValue::Bool(flag) => {
                    if *flag {
                        "True".to_string()
                    } else {
                        "False".to_string()
                    }
                }
                PickleValue::None => "None".to_string(),
                _ => continue,
            };
            out.push(format!("{}{property} {rendered}", indent_of(indent + 1)));
        }
    }
    if let Some(delattr) = field_seq(object, "delattr") {
        for name in &delattr {
            if let PickleValue::Str(name) = name {
                out.push(format!("{}del {name}", indent_of(indent + 1)));
            }
        }
    }
    Ok(())
}

/// One statement node, dispatched on its mirror
/// class. A class the unpickler admitted but the
/// emitter has no proven form for refuses by name —
/// the emitter's set is part of the rung's bounds.
fn emit_statement(
    object: &ObjectValue,
    indent: usize,
    out: &mut Vec<String>,
    depth: usize,
) -> Result<(), FathomError> {
    match object.name.as_str() {
        "Init" => {
            let priority = field_int(object, "priority").unwrap_or(0);
            let block = field_seq(object, "block").unwrap_or_default();
            // The `init python:` form: an init-0 block
            // holding exactly one block-form Python.
            if priority == 0
                && block.len() == 1
                && let PickleValue::Object(child) = &block[0]
            {
                let child = child.borrow();
                if child.name == "Python"
                    && let Some(parts) = pycode_of(&child)?
                    && is_block_form(&parts.source)
                {
                    return emit_python_node(&child, indent, out, true);
                }
            }
            if priority == 0 {
                emit_block(&block, indent, out, depth + 1)
            } else if block.len() == 1 {
                if let PickleValue::Object(child) = &block[0] {
                    let child = child.borrow();
                    if child.name == "Python"
                        && let Some(parts) = pycode_of(&child)?
                        && is_block_form(&parts.source)
                    {
                        out.push(format!(
                            "{}init {priority} python{}:",
                            indent_of(indent),
                            if field_bool(&child, "hide") == Some(true) {
                                " hide"
                            } else {
                                ""
                            }
                        ));
                        emit_python_body(&parts.source, indent + 1, out);
                        return Ok(());
                    }
                }
                out.push(format!("{}init {priority}:", indent_of(indent)));
                emit_block(&block, indent + 1, out, depth + 1)
            } else {
                out.push(format!("{}init {priority}:", indent_of(indent)));
                emit_block(&block, indent + 1, out, depth + 1)
            }
        }
        "Label" => {
            let name = field_str(object, "_name")
                .or_else(|| field_str(object, "name"))
                .unwrap_or("");
            let params = format_signature(object, "parameters")?;
            out.push(format!("{}label {name}{params}:", indent_of(indent)));
            let block = field_seq(object, "block").unwrap_or_default();
            if block.is_empty() {
                out.push(format!("{}pass", indent_of(indent + 1)));
            } else {
                emit_block(&block, indent + 1, out, depth + 1)?;
            }
            Ok(())
        }
        "Say" | "TranslateSay" => {
            let what = field_str(object, "what")
                .ok_or_else(|| shape(format!("{} node carries no dialogue text", object.name)))?;
            let mut line = indent_of(indent);
            let who = field_expr(object, "who").or_else(|| {
                field_str(object, "who_fast")
                    .filter(|text| !text.is_empty())
                    .map(str::to_string)
            });
            if let Some(who) = &who {
                line.push_str(who);
                line.push(' ');
            }
            if let Some(attributes) = field_seq(object, "attributes") {
                let names: Vec<String> = attributes
                    .iter()
                    .filter_map(|value| match value {
                        PickleValue::Str(text) => Some(text.clone()),
                        _ => None,
                    })
                    .collect();
                if !names.is_empty() {
                    line.push_str(&names.join(" "));
                    line.push(' ');
                }
            }
            line.push_str(&quote_text(what));
            if field_bool(object, "interact") == Some(false) {
                line.push_str(" nointeract");
            }
            out.push(line);
            Ok(())
        }
        "Menu" => {
            out.push(format!("{}menu:", indent_of(indent)));
            let items = field_seq(object, "items").unwrap_or_default();
            let arguments = field_seq(object, "item_arguments").unwrap_or_default();
            for (index, item) in items.iter().enumerate() {
                let Some(parts) = seq_items(item) else {
                    continue;
                };
                if parts.len() != 3 {
                    continue;
                }
                let caption = match &parts[0] {
                    PickleValue::Str(text) => text.clone(),
                    _ => continue,
                };
                let mut line = format!("{}{}", indent_of(indent + 1), quote_text(&caption));
                if let Some(condition) = expr_text(&parts[1])
                    && condition != "True"
                {
                    line.push_str(&format!(" if {condition}"));
                }
                if let Some(argument) = arguments.get(index)
                    && let PickleValue::Object(argument) = argument
                {
                    let text = {
                        // Reuse the ArgumentInfo formatter
                        // through a synthetic holder.
                        let holder = ObjectValue {
                            name: "MenuItem".to_string(),
                            fields: vec![(
                                "args".to_string(),
                                PickleValue::Object(argument.clone()),
                            )],
                            items: Vec::new(),
                        };
                        format_arguments(&holder, "args")?
                    };
                    if text != "()" {
                        line.push_str(&format!(" {text}"));
                    }
                }
                match &parts[2] {
                    PickleValue::None => out.push(line),
                    block => {
                        out.push(format!("{line}:"));
                        let block = seq_items(block).unwrap_or_default();
                        if block.is_empty() {
                            out.push(format!("{}pass", indent_of(indent + 2)));
                        } else {
                            emit_block(&block, indent + 2, out, depth + 1)?;
                        }
                    }
                }
            }
            Ok(())
        }
        "Jump" => {
            let line = if field_bool(object, "expression") == Some(true) {
                let target = field_expr(object, "target").unwrap_or_default();
                format!("{}jump expression {target}", indent_of(indent))
            } else {
                let target = field_str(object, "target")
                    .map(str::to_string)
                    .or_else(|| field_expr(object, "target"))
                    .unwrap_or_default();
                format!("{}jump {target}", indent_of(indent))
            };
            out.push(line);
            Ok(())
        }
        "Call" => {
            let mut line = if field_bool(object, "expression") == Some(true) {
                let label = field_expr(object, "label").unwrap_or_default();
                format!("{}call expression {label}", indent_of(indent))
            } else {
                let label = field_str(object, "label")
                    .map(str::to_string)
                    .or_else(|| field_expr(object, "label"))
                    .unwrap_or_default();
                format!("{}call {label}", indent_of(indent))
            };
            line.push_str(&format_arguments(object, "arguments")?);
            if let Some(returnlabel) = field_str(object, "returnlabel") {
                line.push_str(&format!(" from {returnlabel}"));
            }
            out.push(line);
            Ok(())
        }
        "Return" => {
            let line = match field_expr(object, "expression") {
                Some(source) => format!("{}return {source}", indent_of(indent)),
                None => format!("{}return", indent_of(indent)),
            };
            out.push(line);
            Ok(())
        }
        "Pass" => {
            out.push(format!("{}pass", indent_of(indent)));
            Ok(())
        }
        "If" => {
            let entries = field_seq(object, "entries").unwrap_or_default();
            for (index, entry) in entries.iter().enumerate() {
                let Some(parts) = seq_items(entry) else {
                    continue;
                };
                if parts.len() != 2 {
                    continue;
                }
                let condition = expr_text(&parts[0]);
                let is_else = matches!(condition.as_deref(), None | Some("True"));
                let header = if index == 0 {
                    format!("if {}:", condition.clone().unwrap_or_default())
                } else if is_else {
                    "else:".to_string()
                } else {
                    format!("elif {}:", condition.clone().unwrap_or_default())
                };
                out.push(format!("{}{header}", indent_of(indent)));
                let block = seq_items(&parts[1]).unwrap_or_default();
                if block.is_empty() {
                    out.push(format!("{}pass", indent_of(indent + 1)));
                } else {
                    emit_block(&block, indent + 1, out, depth + 1)?;
                }
            }
            Ok(())
        }
        "While" => {
            let condition = field_expr(object, "condition").unwrap_or_default();
            out.push(format!("{}while {condition}:", indent_of(indent)));
            let block = field_seq(object, "block").unwrap_or_default();
            if block.is_empty() {
                out.push(format!("{}pass", indent_of(indent + 1)));
            } else {
                emit_block(&block, indent + 1, out, depth + 1)?;
            }
            Ok(())
        }
        "Python" => emit_python_node(object, indent, out, false),
        "EarlyPython" => emit_python_node(object, indent, out, true),
        "Define" | "Default" => {
            let keyword = if object.name == "Define" {
                "define"
            } else {
                "default"
            };
            let name = definition_name(object);
            let Some(parts) = pycode_of(object)? else {
                return Err(shape(format!("{} node carries no PyCode", object.name)));
            };
            out.push(format!(
                "{}{keyword} {name} = {}",
                indent_of(indent),
                parts.source.trim()
            ));
            Ok(())
        }
        "Image" => {
            let name = match field(object, "imgname").and_then(|value| seq_items(&value)) {
                Some(parts) => parts
                    .iter()
                    .filter_map(|part| match part {
                        PickleValue::Str(text) => Some(text.clone()),
                        _ => None,
                    })
                    .collect::<Vec<String>>()
                    .join(" "),
                None => String::new(),
            };
            if let Some(atl) = field_object(object, "atl") {
                out.push(format!("{}image {name}:", indent_of(indent)));
                emit_atl(&atl.borrow(), indent + 1, out, depth + 1)?;
            } else if let Some(parts) = pycode_of(object)? {
                out.push(format!(
                    "{}image {name} = {}",
                    indent_of(indent),
                    parts.source.trim()
                ));
            } else {
                return Err(shape("Image node carries neither code nor ATL".to_string()));
            }
            Ok(())
        }
        "Scene" => emit_imspec("scene", object, indent, out),
        "Show" => emit_imspec("show", object, indent, out),
        "Hide" => emit_imspec("hide", object, indent, out),
        "With" => {
            let line = if let Some(paired) = field_expr(object, "paired") {
                format!("{}with {paired}", indent_of(indent))
            } else {
                match field(object, "expr") {
                    Some(PickleValue::Str(text)) => {
                        format!("{}with {text}", indent_of(indent))
                    }
                    Some(value) => match expr_text(&value) {
                        Some(source) => {
                            format!("{}with {source}", indent_of(indent))
                        }
                        None => format!("{}with None", indent_of(indent)),
                    },
                    None => format!("{}with None", indent_of(indent)),
                }
            };
            out.push(line);
            Ok(())
        }
        "UserStatement" => {
            let line = field_str(object, "line")
                .ok_or_else(|| shape("UserStatement carries no source line".to_string()))?;
            out.push(format!("{}{}", indent_of(indent), line.trim()));
            Ok(())
        }
        "Transform" => {
            let varname = field_str(object, "varname").unwrap_or("");
            let params = format_signature(object, "parameters")?;
            out.push(format!("{}transform {varname}{params}:", indent_of(indent)));
            if let Some(atl) = field_object(object, "atl") {
                emit_atl(&atl.borrow(), indent + 1, out, depth + 1)?;
            }
            Ok(())
        }
        "Screen" => emit_screen(object, indent, out, depth),
        "Style" => emit_style(object, indent, out),
        other => Err(shape(format!(
            "statement {other} is outside the emitter's proven set"
        ))),
    }
}

fn emit_block(
    statements: &[PickleValue],
    indent: usize,
    out: &mut Vec<String>,
    depth: usize,
) -> Result<(), FathomError> {
    if depth > WALK_DEPTH_MAX {
        return Err(shape(format!(
            "statement nesting deeper than {WALK_DEPTH_MAX}"
        )));
    }
    for statement in statements {
        let PickleValue::Object(object) = statement else {
            return Err(shape(format!(
                "statement block holds a non-node value: {}",
                value_kind(statement)
            )));
        };
        emit_statement(&object.borrow(), indent, out, depth)?;
    }
    Ok(())
}

/// The reconstructed script for one file's statement
/// list, with the rung's provenance header.
fn emit_script(
    statements: &[Rc<RefCell<ObjectValue>>],
    source_name: &str,
) -> Result<String, FathomError> {
    let mut out: Vec<String> = vec![
        format!("# Decompiled by fathom decompile_rpyc from {source_name}"),
        "# Structural reconstruction: formatting, comments, and the".to_string(),
        "# original quote style are not recoverable from the compiled form.".to_string(),
        String::new(),
    ];
    let values: Vec<PickleValue> = statements
        .iter()
        .map(|object| PickleValue::Object(object.clone()))
        .collect();
    emit_block(&values, 0, &mut out, 0)?;
    let mut text = out.join("\n");
    text.push('\n');
    Ok(text)
}

// ----------------------------------------------------------------
// The tool.
// ----------------------------------------------------------------

fn write_atomic(destination: &Path, bytes: &[u8]) -> Result<(), FathomError> {
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot create {}: {error}", parent.display()),
            )
        })?;
    }
    let temp = destination.with_extension("part");
    std::fs::write(&temp, bytes).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot write {}: {error}", temp.display()),
        )
    })?;
    std::fs::rename(&temp, destination).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot rename to {}: {error}", destination.display()),
        )
    })
}

/// The outcome of decompiling one file's bytes.
struct FileDecompile {
    version: Option<i64>,
    census: Census,
    script: String,
    slot2: Option<Census>,
    slot2_error: Option<String>,
}

fn decompile_bytes(bytes: &[u8], display_name: &str) -> Result<FileDecompile, FathomError> {
    let slots = parse_container(bytes)?;
    let slot1 = slots.iter().find(|slot| slot.slot == 1).ok_or_else(|| {
        shape(format!(
            "rpyc container carries slots {:?}, no slot 1 script payload",
            slots.iter().map(|slot| slot.slot).collect::<Vec<u32>>()
        ))
    })?;
    let root_value = Unpickler::new(&slot1.bytes).run()?;
    let root = shape_root(&root_value)?;
    let census = Census::gather(&root.statements)?;
    let script = emit_script(&root.statements, display_name)?;
    // Slot 2 is the translation mirror of slot 1: it
    // is censused (its class histogram and PyCode
    // digest are evidence the mirror matches), never
    // decompiled. A slot-2 failure does not refuse a
    // file whose script slot read cleanly; it is
    // recorded on the census instead.
    let mut slot2_census = None;
    let mut slot2_error = None;
    if let Some(slot2) = slots.iter().find(|slot| slot.slot == 2) {
        match Unpickler::new(&slot2.bytes)
            .run()
            .and_then(|value| shape_root(&value))
            .and_then(|root| Census::gather(&root.statements))
        {
            Ok(census) => slot2_census = Some(census),
            Err(error) => slot2_error = Some(error.message.clone()),
        }
    }
    Ok(FileDecompile {
        version: root.version,
        census,
        script,
        slot2: slot2_census,
        slot2_error,
    })
}

/// Collect the `.rpyc` files under a directory target
/// as (path, relative display name) pairs, sorted by
/// relative name. Symlinks are not followed.
fn collect_rpyc_files(root: &Path) -> Result<Vec<(PathBuf, String)>, FathomError> {
    let mut found: Vec<(PathBuf, String)> = Vec::new();
    let mut pending: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot read {}: {error}", dir.display()),
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read entry in {}: {error}", dir.display()),
                )
            })?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot stat {}: {error}", path.display()),
                )
            })?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                pending.push(path);
            } else if file_type.is_file()
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rpyc"))
            {
                let relative = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                found.push((path, relative));
            }
        }
    }
    found.sort_by(|a, b| a.1.cmp(&b.1));
    if found.len() > RPYC_FILES_MAX {
        return Err(resource(format!(
            "target holds {} rpyc files, over RPYC_FILES_MAX ({RPYC_FILES_MAX})",
            found.len()
        )));
    }
    Ok(found)
}

pub fn decompile_rpyc(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let metadata = std::fs::metadata(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat target: {error}"),
        )
    })?;
    let single_file = metadata.is_file();
    let (subject, files) = if single_file {
        let subject = subject_for_file_with_bound(&path, RPYC_FILE_BYTES_MAX)?;
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "script.rpyc".to_string());
        (Some(subject), vec![(path.clone(), name)])
    } else if metadata.is_dir() {
        (None, collect_rpyc_files(&path)?)
    } else {
        return Err(unsupported(
            "rpyc target is neither a file nor a directory".to_string(),
        ));
    };
    let subject_sha256 = subject.as_ref().map(|subject| subject.sha256.clone());
    let mut rows: Vec<Value> = Vec::with_capacity(files.len());
    let mut bytes_written: u64 = 0;
    let mut decompiled: usize = 0;
    let mut refused: usize = 0;
    let mut slot2_notes: Vec<String> = Vec::new();
    for (file_path, relative) in &files {
        let row = process_file(
            file_path,
            relative,
            &output_dir,
            single_file,
            &mut bytes_written,
        )?;
        match row["status"].as_str() {
            Some("decompiled") => decompiled += 1,
            _ => refused += 1,
        }
        if let Some(note) = row["slot2_error"].as_str() {
            slot2_notes.push(format!("{relative}: {note}"));
        }
        rows.push(row);
    }
    let manifest = json!({
        "entries": rows,
        "notes": [
            "reconstructions are structural: formatting, comments, and quote style of the original sources are not recoverable from the compiled form",
            "slot 2 of each container is the translation mirror of slot 1; it is censused, never decompiled",
        ],
        "target": path.display().to_string(),
        "target_sha256": subject_sha256,
        "tool": "decompile_rpyc",
        "totals": {
            "bytes_written": bytes_written,
            "decompiled": decompiled,
            "entries": rows.len(),
            "refused": refused,
        },
    });
    write_atomic(
        &output_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)
            .unwrap_or_default()
            .as_bytes(),
    )?;
    let retention_key = subject_sha256.unwrap_or_else(|| {
        let mut hasher = Sha256::new();
        for row in &rows {
            if let Some(digest) = row["sha256"].as_str() {
                hasher.update(digest.as_bytes());
            }
        }
        hex_bytes(&hasher.finalize())
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &retention_key, "rpyc_decompile", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut evidence = Evidence::new("decompile_rpyc", "renpy");
    if let Some(subject) = subject {
        evidence.subject = Some(subject);
    }
    evidence.coverage.examined = rows.len() as u64;
    evidence.coverage.total = rows.len() as u64;
    evidence.coverage.exhaustive = refused == 0;
    evidence.add_finding(Finding::new(
        "rpyc_decompile",
        Confidence::Observed,
        json!({
            "bytes_written": bytes_written,
            "decompiled": decompiled,
            "entries": rows.len(),
            "export_digest": digest,
            "output_dir": output_dir.display().to_string(),
            "refused": refused,
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    evidence.add_unknown(
        "source formatting",
        "the compiled form carries no formatting, comments, or quote style; \
         reconstructions are structural, and agreement with shipped sources \
         is measured at AST level, never text level",
    );
    if !slot2_notes.is_empty() {
        evidence.add_unknown(
            "slot 2 census",
            format!(
                "slot 2 did not census for {} file(s): {}",
                slot2_notes.len(),
                slot2_notes.join("; ")
            ),
        );
    }
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "retention failed ({note}); the decompile facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

/// Decompile one file into the output directory and
/// build its manifest row. In single-file mode a
/// refusal propagates as the tool's error (the caller
/// asked about one file); in directory mode it is a
/// manifest row, never a fatal error.
fn process_file(
    file_path: &Path,
    relative: &str,
    output_dir: &Path,
    single_file: bool,
    bytes_written: &mut u64,
) -> Result<Value, FathomError> {
    let fail = |error: FathomError| -> Result<Value, FathomError> {
        if single_file {
            Err(error)
        } else {
            Ok(json!({
                "path": relative,
                "reason": error.message,
                "status": "refused",
            }))
        }
    };
    let metadata = match std::fs::metadata(file_path) {
        Ok(metadata) => metadata,
        Err(error) => {
            return fail(FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot stat {relative}: {error}"),
            ));
        }
    };
    if metadata.len() > RPYC_FILE_BYTES_MAX {
        return fail(resource(format!(
            "{relative} is {} bytes, over RPYC_FILE_BYTES_MAX ({RPYC_FILE_BYTES_MAX})",
            metadata.len()
        )));
    }
    let bytes = match std::fs::read(file_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return fail(FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot read {relative}: {error}"),
            ));
        }
    };
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let file_sha256 = hex_bytes(&hasher.finalize());
    let outcome = match decompile_bytes(&bytes, relative) {
        Ok(outcome) => outcome,
        Err(error) => return fail(error),
    };
    let script_rel = Path::new(relative)
        .with_extension("rpy")
        .to_string_lossy()
        .replace('\\', "/");
    let census_rel = format!("{relative}.census.json");
    let mut census_document = census_json(&outcome.census, relative, outcome.slot2.as_ref());
    census_document["data_version"] = json!(outcome.version);
    if let Some(error) = &outcome.slot2_error {
        census_document["slot2_error"] = json!(error);
    }
    let census_bytes = serde_json::to_string_pretty(&census_document)
        .unwrap_or_default()
        .into_bytes();
    let script_bytes = outcome.script.into_bytes();
    let needed = (script_bytes.len() + census_bytes.len()) as u64;
    if *bytes_written + needed > GAME_EXTRACT_BYTES_MAX {
        return fail(resource(format!(
            "writing {relative} would exceed GAME_EXTRACT_BYTES_MAX ({GAME_EXTRACT_BYTES_MAX})"
        )));
    }
    write_atomic(&output_dir.join(&script_rel), &script_bytes)?;
    write_atomic(&output_dir.join(&census_rel), &census_bytes)?;
    *bytes_written += needed;
    let classes_total: usize = outcome.census.classes.values().sum();
    Ok(json!({
        "census": census_rel,
        "classes_total": classes_total,
        "labels": outcome.census.labels.len(),
        "path": relative,
        "pycode_count": outcome.census.pycode_count,
        "script": script_rel,
        "sha256": file_sha256,
        "size_bytes": metadata.len(),
        "slot2_error": outcome.slot2_error,
        "status": "decompiled",
        "version": outcome.version,
    }))
}

// ----------------------------------------------------------------
// Tests. Fixtures are hand-assembled pickles in the
// real RPC2 layout (the renpy.rs fixture discipline):
// a fixture that mirrors the implementation's hopes
// proves nothing, so every byte below is laid out the
// way Ren'Py's compiler actually writes it — protocol
// 5, NEWOBJ + BUILD state, memoized shared subobjects.
// ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    /// A minimal protocol-5 pickle builder tracking
    /// MEMOIZE indices the way CPython assigns them.
    struct Pb {
        buf: Vec<u8>,
        memo: i64,
    }

    impl Pb {
        fn new() -> Self {
            Pb {
                buf: vec![0x80, 0x05],
                memo: 0,
            }
        }
        fn raw(&mut self, bytes: &[u8]) {
            self.buf.extend_from_slice(bytes);
        }
        fn string(&mut self, text: &str) {
            assert!(text.len() < 256);
            self.buf.push(0x8C);
            self.buf.push(text.len() as u8);
            self.buf.extend_from_slice(text.as_bytes());
        }
        fn int(&mut self, value: i64) {
            if (0..=255).contains(&value) {
                self.buf.push(b'K');
                self.buf.push(value as u8);
            } else {
                self.buf.push(b'J');
                self.buf.extend_from_slice(&(value as i32).to_le_bytes());
            }
        }
        fn memoize(&mut self) -> i64 {
            self.buf.push(0x94);
            let index = self.memo;
            self.memo += 1;
            index
        }
        fn binget(&mut self, index: i64) {
            // BINGET is byte 'h' in CPython's protocol
            // ('j' is LONG_BINGET) — the values here are
            // the protocol's, verified against
            // pickletools disassembly of real .rpyc
            // streams, not the implementation's hopes.
            self.buf.push(b'h');
            self.buf.push(index as u8);
        }
        fn global(&mut self, module: &str, name: &str) {
            self.string(module);
            self.string(name);
            self.buf.push(0x93);
        }
        fn newobj(&mut self, module: &str, name: &str) {
            self.global(module, name);
            self.buf.push(b')');
            self.buf.push(0x81);
        }
        /// Open a (None, dict) BUILD state: the caller
        /// adds pairs with state_pair, then close_state.
        fn open_state(&mut self) {
            self.buf.push(b'N');
            self.buf.push(b'}');
        }
        fn state_pair(&mut self, key: &str) {
            self.string(key);
        }
        fn close_state(&mut self) {
            self.buf.push(0x86);
            self.buf.push(b'b');
        }
        fn stop(mut self) -> Vec<u8> {
            self.buf.push(b'.');
            self.buf
        }
    }

    fn zlib_compress(payload: &[u8]) -> Vec<u8> {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(payload).expect("compress fixture");
        encoder.finish().expect("finish fixture")
    }

    fn container(slot1: &[u8]) -> Vec<u8> {
        let compressed = zlib_compress(slot1);
        let header_len = 10 + 12 + 12;
        let mut out = b"RENPY RPC2".to_vec();
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(header_len as u32).to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&compressed);
        out
    }

    fn data_dict(pb: &mut Pb) {
        pb.buf.push(b'}');
        pb.buf.push(b'(');
        pb.string("version");
        pb.int(5_003_000);
        pb.string("key");
        pb.string("unlocked");
        pb.buf.push(b'u');
    }

    /// One Say node with the given dialogue.
    fn say(pb: &mut Pb, what: &str) {
        pb.newobj("renpy.ast", "Say");
        pb.open_state();
        pb.state_pair("what");
        pb.string(what);
        pb.buf.push(b's');
        pb.state_pair("who_fast");
        pb.string("e");
        pb.buf.push(b's');
        pb.close_state();
    }

    /// A PyCode object whose state is the version-`v`
    /// seven-tuple carrying `source`.
    fn pycode(pb: &mut Pb, version: i64, source: &str) {
        pb.newobj("renpy.ast", "PyCode");
        pb.buf.push(b'(');
        pb.int(version);
        pb.global("renpy.astsupport", "PyExpr");
        // The real six-argument PyExpr reduction:
        // (source, filename, line, int, int, int).
        pb.buf.push(b'(');
        pb.string(source);
        pb.string("script.rpy");
        pb.int(3);
        pb.int(3);
        pb.int(12_345);
        pb.int(0);
        pb.buf.push(b't');
        pb.buf.push(b'R');
        pb.string("script.rpy");
        pb.int(3);
        pb.buf.push(0x86);
        pb.string("exec");
        pb.int(3);
        pb.int(12_345);
        pb.int(0);
        pb.buf.push(b't');
        pb.buf.push(b'b');
    }

    /// (data, [Label start [Say, Jump], Define x = 1])
    fn script_pickle() -> Vec<u8> {
        let mut pb = Pb::new();
        data_dict(&mut pb);
        pb.buf.push(b'(');
        // Label start, block [Say, Jump].
        pb.newobj("renpy.ast", "Label");
        pb.open_state();
        pb.state_pair("_name");
        pb.string("start");
        pb.buf.push(b's');
        pb.state_pair("block");
        pb.buf.push(b'(');
        say(&mut pb, "Hello.");
        pb.newobj("renpy.ast", "Jump");
        pb.open_state();
        pb.state_pair("target");
        pb.string("end");
        pb.buf.push(b's');
        pb.close_state();
        pb.buf.push(b'l');
        pb.buf.push(b's');
        pb.close_state();
        // Define x = 1 (PyCode built, memoized, popped).
        pycode(&mut pb, 1, "1");
        let code_index = pb.memoize();
        pb.buf.push(b'0');
        pb.newobj("renpy.ast", "Define");
        pb.open_state();
        pb.state_pair("varname");
        pb.string("x");
        pb.buf.push(b's');
        pb.state_pair("code");
        pb.binget(code_index);
        pb.buf.push(b's');
        pb.close_state();
        pb.buf.push(b'l');
        pb.buf.push(0x86);
        pb.stop()
    }

    #[test]
    fn decompiles_the_fixture_script() {
        let bytes = container(&script_pickle());
        let outcome = decompile_bytes(&bytes, "script.rpyc").expect("fixture decompiles");
        assert_eq!(outcome.version, Some(5_003_000));
        assert_eq!(outcome.census.labels, vec!["start".to_string()]);
        assert_eq!(outcome.census.say_what, vec!["Hello.".to_string()]);
        assert_eq!(outcome.census.jump_targets, vec!["end".to_string()]);
        assert_eq!(outcome.census.define_names, vec!["x".to_string()]);
        assert_eq!(outcome.census.pycode_count, 1);
        assert_eq!(outcome.census.classes.get("Label"), Some(&1));
        assert_eq!(outcome.census.classes.get("Say"), Some(&1));
        assert!(
            outcome.script.contains("label start:"),
            "{}",
            outcome.script
        );
        assert!(
            outcome.script.contains("e \"Hello.\""),
            "{}",
            outcome.script
        );
        assert!(outcome.script.contains("jump end"), "{}", outcome.script);
        assert!(
            outcome.script.contains("define x = 1"),
            "{}",
            outcome.script
        );
    }

    #[test]
    fn shared_block_is_one_object_with_two_positions() {
        // Two labels whose block is the SAME memoized
        // list (built once, fetched twice while the
        // labels were under construction).
        let mut pb = Pb::new();
        data_dict(&mut pb);
        pb.buf.push(b'(');
        say(&mut pb, "Shared.");
        pb.buf.push(b'l');
        let block_index = pb.memoize();
        pb.buf.push(b'0');
        pb.buf.push(b'(');
        for name in ["a", "b"] {
            pb.newobj("renpy.ast", "Label");
            pb.open_state();
            pb.state_pair("_name");
            pb.string(name);
            pb.buf.push(b's');
            pb.state_pair("block");
            pb.binget(block_index);
            pb.buf.push(b's');
            pb.close_state();
        }
        pb.buf.push(b'l');
        pb.buf.push(0x86);
        let bytes = container(&pb.stop());
        let outcome = decompile_bytes(&bytes, "shared.rpyc").expect("shared fixture");
        // The histogram counts the shared Say once…
        assert_eq!(outcome.census.classes.get("Say"), Some(&1));
        // …but structure is positional: it stands in
        // both labels.
        assert_eq!(
            outcome.census.say_what,
            vec!["Shared.".to_string(), "Shared.".to_string()]
        );
        assert_eq!(
            outcome.census.labels,
            vec!["a".to_string(), "b".to_string()]
        );
        assert_eq!(outcome.script.matches("Shared.").count(), 2);
    }

    #[test]
    fn refuses_a_global_outside_the_allowlist() {
        let mut pb = Pb::new();
        pb.raw(b"c");
        pb.raw(b"os\nsystem\n");
        pb.buf.push(b')');
        pb.buf.push(0x81);
        let error = Unpickler::new(&pb.stop()).run().expect_err("must refuse");
        assert!(error.message.contains("os.system"), "{}", error.message);
    }

    #[test]
    fn refuses_reduce_of_a_mirror_class() {
        let mut pb = Pb::new();
        pb.global("renpy.ast", "Label");
        pb.string("x");
        pb.buf.push(0x85);
        pb.buf.push(b'R');
        let error = Unpickler::new(&pb.stop()).run().expect_err("must refuse");
        assert!(
            error.message.contains("renpy.ast.Label"),
            "{}",
            error.message
        );
    }

    #[test]
    fn refuses_newobj_of_a_nameable_non_mirror_global() {
        let mut pb = Pb::new();
        pb.newobj("renpy.ui", "_imagebutton");
        let error = Unpickler::new(&pb.stop()).run().expect_err("must refuse");
        assert!(
            error.message.contains("renpy.ui._imagebutton"),
            "{}",
            error.message
        );
    }

    #[test]
    fn refuses_persid_by_name() {
        let mut pb = Pb::new();
        pb.raw(b"P");
        pb.raw(b"anything\n");
        let error = Unpickler::new(&pb.stop()).run().expect_err("must refuse");
        assert!(error.message.contains("PERSID"), "{}", error.message);
    }

    #[test]
    fn refuses_inst_by_name() {
        let mut pb = Pb::new();
        pb.raw(b"i");
        let error = Unpickler::new(&pb.stop()).run().expect_err("must refuse");
        assert!(error.message.contains("INST"), "{}", error.message);
    }

    #[test]
    fn refuses_an_unknown_class_by_name() {
        let mut pb = Pb::new();
        pb.newobj("renpy.ast", "FromTheFuture");
        let error = Unpickler::new(&pb.stop()).run().expect_err("must refuse");
        assert!(
            error.message.contains("renpy.ast.FromTheFuture"),
            "{}",
            error.message
        );
    }

    #[test]
    fn refuses_a_bare_zlib_stream_as_rpyc1() {
        let bytes = zlib_compress(&script_pickle());
        let error = parse_container(&bytes).err().expect("must refuse");
        assert!(error.message.contains("RPYC1"), "{}", error.message);
    }

    #[test]
    fn refuses_a_corrupted_slot_cleanly() {
        let mut bytes = container(&script_pickle());
        // The last byte of the file is the zlib
        // Adler-32 checksum: flipping it is a
        // deterministic corruption.
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        let error = decompile_bytes(&bytes, "corrupt.rpyc")
            .err()
            .expect("must refuse");
        assert!(!error.message.is_empty());
    }

    #[test]
    fn refuses_an_unproven_pycode_state_version() {
        let mut pb = Pb::new();
        data_dict(&mut pb);
        pb.buf.push(b'(');
        pycode(&mut pb, 2, "1");
        pb.buf.push(b'l');
        pb.buf.push(0x86);
        let bytes = container(&pb.stop());
        let error = decompile_bytes(&bytes, "v2.rpyc")
            .err()
            .expect("must refuse");
        assert!(
            error.message.contains("PyCode state version 2"),
            "{}",
            error.message
        );
    }

    #[test]
    fn decompiles_a_hide_statement() {
        // The boundhearts population cure (BH-C, 2026-12-18):
        // renpy.ast.Hide is an imspec statement like Show,
        // and real game scripts name it; before the cure
        // every file using `hide` refused at the allowlist.
        let mut pb = Pb::new();
        data_dict(&mut pb);
        pb.buf.push(b'(');
        pb.newobj("renpy.ast", "Hide");
        pb.open_state();
        pb.state_pair("imspec");
        pb.buf.push(b'(');
        pb.buf.push(b'(');
        pb.string("eileen");
        pb.buf.push(b'l');
        pb.buf.push(b'N');
        pb.buf.push(b'N');
        pb.buf.push(b'(');
        pb.buf.push(b'l');
        pb.buf.push(b'N');
        pb.buf.push(b'(');
        pb.buf.push(b'l');
        pb.buf.push(b'N');
        pb.buf.push(b't');
        pb.buf.push(b's');
        pb.close_state();
        pb.buf.push(b'l');
        pb.buf.push(0x86);
        let bytes = container(&pb.stop());
        let outcome = decompile_bytes(&bytes, "hide.rpyc").expect("hide fixture decompiles");
        assert_eq!(outcome.census.classes.get("Hide"), Some(&1));
        assert!(
            outcome.script.contains("hide eileen"),
            "{}",
            outcome.script
        );
    }

    #[test]
    fn sl2vbar_is_nameable_but_not_constructible() {
        // sl2vbar is a screen displayable factory in the
        // same family as the already-proven sl2bar: a
        // pickle may NAME it as data, never construct it.
        assert!(is_nameable("renpy.sl2.sldisplayables.sl2vbar"));
        assert!(!is_mirror_class("renpy.sl2.sldisplayables.sl2vbar"));
    }
}
