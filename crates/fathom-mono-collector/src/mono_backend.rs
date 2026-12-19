//! Mono backend: enumeration and resolution through the
//! Mono embedding API (`mono_*` exports of the libmono
//! the target itself loaded), resolved with `dlsym`.
//!
//! Instance finding is a **static-root walk**: every
//! loaded class's static reference fields are the roots,
//! and the walk follows instance reference fields and
//! reference-array elements breadth-first, bounded by
//! [`WALK_NODES_MAX`] and [`WALK_DEPTH_MAX`]. The Mono
//! embedding API offers no heap enumeration, so objects
//! reachable only from a native or stack root are outside
//! the walk's bound — the mechanism name in every answer
//! (`static_root_walk`) states that bound rather than
//! hiding it. Static field reads go through
//! `mono_field_static_get_value`, which can run the
//! owning type's static constructor if the runtime has
//! not run it yet; method resolution goes through
//! `mono_compile_method`, which JIT-compiles on demand.
//! Both are the runtime's own documented behaviour.

use std::collections::{HashSet, VecDeque};
use std::ffi::{CString, c_char, c_void};
use std::sync::Mutex;

use serde_json::{Value, json};

use super::{
    AssemblyEntry, ClassEntry, EnumOutcome, FieldEntry, Handshake, INSTANCES_MAX, InstancesResult,
    MethodEntry, Symbols, WALK_DEPTH_MAX, WALK_NODES_MAX, cstr, full_name,
};

type Ptr = *mut c_void;

// The Mono embedding API, declared at its documented
// signatures (mono/metadata/*.h). Every pointer is an
// opaque runtime handle.
type MonoDomainGet = unsafe extern "C" fn() -> Ptr;
type MonoThreadAttach = unsafe extern "C" fn(Ptr) -> Ptr;
type MonoAssemblyForeach = unsafe extern "C" fn(Option<extern "C" fn(Ptr, Ptr)>, Ptr);
type MonoAssemblyGetImage = unsafe extern "C" fn(Ptr) -> Ptr;
type MonoImageGetName = unsafe extern "C" fn(Ptr) -> *const c_char;
type MonoImageGetTableInfo = unsafe extern "C" fn(Ptr, i32) -> Ptr;
type MonoTableInfoGetRows = unsafe extern "C" fn(Ptr) -> i32;
type MonoMetadataDecodeRowCol = unsafe extern "C" fn(Ptr, i32, u32) -> u32;
type MonoMetadataStringHeap = unsafe extern "C" fn(Ptr, u32) -> *const c_char;
type MonoClassFromName = unsafe extern "C" fn(Ptr, *const c_char, *const c_char) -> Ptr;
type MonoClassGetName = unsafe extern "C" fn(Ptr) -> *const c_char;
type MonoClassGetFields = unsafe extern "C" fn(Ptr, *mut Ptr) -> Ptr;
type MonoClassGetMethods = unsafe extern "C" fn(Ptr, *mut Ptr) -> Ptr;
type MonoClassGetParent = unsafe extern "C" fn(Ptr) -> Ptr;
type MonoClassIsValuetype = unsafe extern "C" fn(Ptr) -> i32;
type MonoClassValueSize = unsafe extern "C" fn(Ptr, *mut u32) -> i32;
type MonoClassGetElementClass = unsafe extern "C" fn(Ptr) -> Ptr;
type MonoClassGetRank = unsafe extern "C" fn(Ptr) -> i32;
type MonoFieldGetName = unsafe extern "C" fn(Ptr) -> *const c_char;
type MonoFieldGetType = unsafe extern "C" fn(Ptr) -> Ptr;
type MonoFieldGetOffset = unsafe extern "C" fn(Ptr) -> i32;
type MonoFieldGetFlags = unsafe extern "C" fn(Ptr) -> i32;
type MonoMethodGetName = unsafe extern "C" fn(Ptr) -> *const c_char;
type MonoMethodSignature = unsafe extern "C" fn(Ptr) -> Ptr;
type MonoSignatureGetParamCount = unsafe extern "C" fn(Ptr) -> u32;
type MonoSignatureGetReturnType = unsafe extern "C" fn(Ptr) -> Ptr;
type MonoTypeGetName = unsafe extern "C" fn(Ptr) -> *mut c_char;
type MonoTypeGetClass = unsafe extern "C" fn(Ptr) -> Ptr;
type MonoCompileMethod = unsafe extern "C" fn(Ptr) -> Ptr;
type MonoClassVtable = unsafe extern "C" fn(Ptr, Ptr) -> Ptr;
type MonoFieldStaticGetValue = unsafe extern "C" fn(Ptr, Ptr, Ptr);
type MonoObjectGetClass = unsafe extern "C" fn(Ptr) -> Ptr;
type MonoArrayLength = unsafe extern "C" fn(Ptr) -> usize;
type MonoArrayAddrWithSize = unsafe extern "C" fn(Ptr, i32, usize) -> *mut c_char;
type MonoFree = unsafe extern "C" fn(Ptr);

const MONO_TABLE_TYPEDEF: i32 = 2;
const FIELD_ATTRIBUTE_STATIC: u32 = 0x0010;

/// ECMA-335 primitive sizes by full type name (the fallback
/// size route for a static field whose type has no class).
fn primitive_size(type_name: &str) -> Option<usize> {
    Some(match type_name {
        "System.Boolean" | "System.SByte" | "System.Byte" => 1,
        "System.Char" | "System.Int16" | "System.UInt16" => 2,
        "System.Int32" | "System.UInt32" | "System.Single" => 4,
        "System.Int64" | "System.UInt64" | "System.Double" | "System.IntPtr" | "System.UIntPtr" => {
            8
        }
        _ => return None,
    })
}

pub struct Mono {
    symbols: Symbols,
    domain: usize,
    /// (image, class) pairs in typedef order, built once.
    classes: Vec<(usize, usize)>,
    class_entries: Vec<ClassEntry>,
}

impl Mono {
    pub fn new() -> Self {
        Mono {
            symbols: Symbols::new(),
            domain: 0,
            classes: Vec::new(),
            class_entries: Vec::new(),
        }
    }

    fn sym<T>(&mut self, name: &'static str) -> Result<T, String>
    where
        T: Copy,
    {
        let addr = self.symbols.get(name)?;
        // SAFETY: `addr` is the address of the named public
        // embedding export; callers transmute only to that
        // export's documented signature.
        Ok(unsafe { std::mem::transmute_copy::<usize, T>(&addr) })
    }

    /// All loaded images, in `mono_assembly_foreach` order.
    fn images(&mut self) -> Result<Vec<(String, usize)>, String> {
        let foreach: MonoAssemblyForeach = self.sym("mono_assembly_foreach")?;
        let get_image: MonoAssemblyGetImage = self.sym("mono_assembly_get_image")?;
        let get_name: MonoImageGetName = self.sym("mono_image_get_name")?;
        static COLLECTED: Mutex<Vec<usize>> = Mutex::new(Vec::new());
        extern "C" fn collect(assembly: Ptr, _user: Ptr) {
            // The image pointer is filled in by the caller
            // of the callback through the assembly pointer;
            // stash assemblies, resolve images outside.
            COLLECTED
                .lock()
                .expect("collector mutex")
                .push(assembly as usize);
        }
        COLLECTED.lock().expect("collector mutex").clear();
        // SAFETY: the callback only records pointers; the
        // runtime owns the assemblies for the process life.
        unsafe { foreach(Some(collect), std::ptr::null_mut()) };
        let assemblies = COLLECTED.lock().expect("collector mutex").clone();
        let mut images = Vec::new();
        for assembly in assemblies {
            // SAFETY: assembly handles from the runtime's
            // own enumeration, valid for the process life.
            let image = unsafe { get_image(assembly as Ptr) };
            if image.is_null() {
                continue;
            }
            let name = unsafe { cstr(get_name(image)) };
            images.push((name, image as usize));
        }
        Ok(images)
    }

    /// Build (once) the class census: every typedef row of
    /// every image resolved through `mono_class_from_name`.
    /// Rows that do not resolve (the `<Module>` row, some
    /// nested shapes) are counted in the entry set only as
    /// absences — the census reports what the runtime
    /// itself hands back.
    fn build_classes(&mut self) -> Result<(), String> {
        if !self.classes.is_empty() {
            return Ok(());
        }
        let get_table: MonoImageGetTableInfo = self.sym("mono_image_get_table_info")?;
        let get_rows: MonoTableInfoGetRows = self.sym("mono_table_info_get_rows")?;
        let decode_col: MonoMetadataDecodeRowCol = self.sym("mono_metadata_decode_row_col")?;
        let string_heap: MonoMetadataStringHeap = self.sym("mono_metadata_string_heap")?;
        let from_name: MonoClassFromName = self.sym("mono_class_from_name")?;
        let get_name: MonoClassGetName = self.sym("mono_class_get_name")?;
        let get_ns: MonoClassGetName = self.sym("mono_class_get_namespace")?;
        for (assembly, image) in self.images()? {
            // SAFETY: image handles from the runtime's own
            // enumeration; table/heap reads are the public
            // metadata surface.
            let table = unsafe { get_table(image as Ptr, MONO_TABLE_TYPEDEF) };
            if table.is_null() {
                continue;
            }
            let rows = unsafe { get_rows(table) };
            for row in 0..rows {
                let name_idx = unsafe { decode_col(table, row, 1) };
                let ns_idx = unsafe { decode_col(table, row, 2) };
                let name = unsafe { cstr(string_heap(image as Ptr, name_idx)) };
                let namespace = unsafe { cstr(string_heap(image as Ptr, ns_idx)) };
                if name.is_empty() || name == "<Module>" {
                    continue;
                }
                let c_name = CString::new(name.as_str()).unwrap_or_default();
                let c_ns = CString::new(namespace.as_str()).unwrap_or_default();
                let class = unsafe { from_name(image as Ptr, c_ns.as_ptr(), c_name.as_ptr()) };
                if class.is_null() {
                    continue;
                }
                let live_name = unsafe { cstr(get_name(class)) };
                let live_ns = unsafe { cstr(get_ns(class)) };
                let (field_count, method_count) = self.class_counts(class as usize)?;
                self.classes.push((image, class as usize));
                self.class_entries.push(ClassEntry {
                    assembly: assembly.clone(),
                    namespace: live_ns.clone(),
                    name: live_name.clone(),
                    full_name: full_name(&live_ns, &live_name),
                    field_count,
                    method_count,
                });
            }
        }
        Ok(())
    }

    fn class_counts(&mut self, class: usize) -> Result<(usize, usize), String> {
        let get_fields: MonoClassGetFields = self.sym("mono_class_get_fields")?;
        let get_methods: MonoClassGetMethods = self.sym("mono_class_get_methods")?;
        let mut fields = 0usize;
        let mut iter: Ptr = std::ptr::null_mut();
        // SAFETY: class handle from the runtime census;
        // the iterator protocol is the documented one.
        while !unsafe { get_fields(class as Ptr, &mut iter) }.is_null() {
            fields += 1;
        }
        let mut methods = 0usize;
        let mut iter: Ptr = std::ptr::null_mut();
        while !unsafe { get_methods(class as Ptr, &mut iter) }.is_null() {
            methods += 1;
        }
        Ok((fields, methods))
    }

    /// The class's fields, its own and inherited, each with
    /// the declaring class resolved (offsets are absolute
    /// from the object base, so inheritance needs no math).
    /// The full name of one census class, for skip
    /// reporting; falls back to the handle when the
    /// name exports themselves are the failure.
    fn class_full_name(&mut self, class: usize) -> String {
        let get_cname: MonoClassGetName = match self.sym("mono_class_get_name") {
            Ok(s) => s,
            Err(_) => return format!("{class:#x}"),
        };
        let get_cns: MonoClassGetName = match self.sym("mono_class_get_namespace") {
            Ok(s) => s,
            Err(_) => return format!("{class:#x}"),
        };
        // SAFETY: class handles from the census.
        let n = unsafe { cstr(get_cname(class as Ptr)) };
        let ns = unsafe { cstr(get_cns(class as Ptr)) };
        full_name(&ns, &n)
    }

    fn fields_of(&mut self, class: usize) -> Result<Vec<(usize, FieldEntry)>, String> {
        let get_fields: MonoClassGetFields = self.sym("mono_class_get_fields")?;
        let get_parent: MonoClassGetParent = self.sym("mono_class_get_parent")?;
        let get_name: MonoFieldGetName = self.sym("mono_field_get_name")?;
        let get_type: MonoFieldGetType = self.sym("mono_field_get_type")?;
        let get_offset: MonoFieldGetOffset = self.sym("mono_field_get_offset")?;
        let get_flags: MonoFieldGetFlags = self.sym("mono_field_get_flags")?;
        let type_name: MonoTypeGetName = self.sym("mono_type_get_name")?;
        let free: Option<MonoFree> = self.sym("mono_free").ok();
        let mut out = Vec::new();
        let mut current = class;
        while current != 0 {
            let class_name = {
                let get_cname: MonoClassGetName = self.sym("mono_class_get_name")?;
                let get_cns: MonoClassGetName = self.sym("mono_class_get_namespace")?;
                // SAFETY: class handles from the census.
                let n = unsafe { cstr(get_cname(current as Ptr)) };
                let ns = unsafe { cstr(get_cns(current as Ptr)) };
                full_name(&ns, &n)
            };
            let mut iter: Ptr = std::ptr::null_mut();
            // SAFETY: iterator protocol per the embedding docs.
            loop {
                let field = unsafe { get_fields(current as Ptr, &mut iter) };
                if field.is_null() {
                    break;
                }
                let name = unsafe { cstr(get_name(field)) };
                let ty = unsafe { get_type(field) };
                let raw = unsafe { type_name(ty) };
                let type_text = unsafe { cstr(raw as *const c_char) };
                if let (Some(free), false) = (free, raw.is_null()) {
                    // SAFETY: mono_type_get_name hands the
                    // caller a mono_free-able string.
                    unsafe { free(raw as Ptr) };
                }
                let flags = unsafe { get_flags(field) } as u32;
                out.push((
                    field as usize,
                    FieldEntry {
                        class: class_name.clone(),
                        name,
                        type_name: type_text,
                        offset: i64::from(unsafe { get_offset(field) }),
                        flags,
                        is_static: flags & FIELD_ATTRIBUTE_STATIC != 0,
                    },
                ));
            }
            // SAFETY: parent handles chain to the root class.
            current = unsafe { get_parent(current as Ptr) } as usize;
        }
        Ok(out)
    }

    fn methods_of(&mut self, class: usize) -> Result<Vec<(usize, MethodEntry)>, String> {
        let get_methods: MonoClassGetMethods = self.sym("mono_class_get_methods")?;
        let get_parent: MonoClassGetParent = self.sym("mono_class_get_parent")?;
        let get_name: MonoMethodGetName = self.sym("mono_method_get_name")?;
        let signature: MonoMethodSignature = self.sym("mono_method_signature")?;
        let param_count: MonoSignatureGetParamCount = self.sym("mono_signature_get_param_count")?;
        let return_type: MonoSignatureGetReturnType = self.sym("mono_signature_get_return_type")?;
        let type_name: MonoTypeGetName = self.sym("mono_type_get_name")?;
        let free: Option<MonoFree> = self.sym("mono_free").ok();
        let mut out = Vec::new();
        let mut current = class;
        while current != 0 {
            let class_name = {
                let get_cname: MonoClassGetName = self.sym("mono_class_get_name")?;
                let get_cns: MonoClassGetName = self.sym("mono_class_get_namespace")?;
                let n = unsafe { cstr(get_cname(current as Ptr)) };
                let ns = unsafe { cstr(get_cns(current as Ptr)) };
                full_name(&ns, &n)
            };
            let mut iter: Ptr = std::ptr::null_mut();
            loop {
                let method = unsafe { get_methods(current as Ptr, &mut iter) };
                if method.is_null() {
                    break;
                }
                let name = unsafe { cstr(get_name(method)) };
                let sig = unsafe { signature(method) };
                let (params, ret) = if sig.is_null() {
                    (0, String::new())
                } else {
                    let raw = unsafe { type_name(return_type(sig)) };
                    let text = unsafe { cstr(raw as *const c_char) };
                    if let (Some(free), false) = (free, raw.is_null()) {
                        unsafe { free(raw as Ptr) };
                    }
                    (unsafe { param_count(sig) }, text)
                };
                out.push((
                    method as usize,
                    MethodEntry {
                        class: class_name.clone(),
                        name,
                        param_count: params,
                        return_type: ret,
                    },
                ));
            }
            current = unsafe { get_parent(current as Ptr) } as usize;
        }
        Ok(out)
    }

    fn find_class(&mut self, full: &str) -> Result<usize, String> {
        self.build_classes()?;
        let idx = self
            .class_entries
            .iter()
            .position(|e| e.full_name == full)
            .ok_or_else(|| format!("class '{full}' is not loaded in this runtime"))?;
        Ok(self.classes[idx].1)
    }

    /// (image, class) for a full name — the instances walk
    /// scopes its roots to the target class's own image.
    fn find_class_image(&mut self, full: &str) -> Result<(usize, usize), String> {
        self.build_classes()?;
        let idx = self
            .class_entries
            .iter()
            .position(|e| e.full_name == full)
            .ok_or_else(|| format!("class '{full}' is not loaded in this runtime"))?;
        Ok(self.classes[idx])
    }

    /// Read one static field's value through the runtime
    /// accessor into a JSON shape: scalars by value,
    /// references by object address, strings by content.
    fn static_value(
        &mut self,
        class: usize,
        field: usize,
        entry: &FieldEntry,
    ) -> Result<Value, String> {
        let vtable_fn: MonoClassVtable = self.sym("mono_class_vtable")?;
        let get_value: MonoFieldStaticGetValue = self.sym("mono_field_static_get_value")?;
        let get_type_class: MonoTypeGetClass = self.sym("mono_type_get_class")?;
        let is_valuetype: MonoClassIsValuetype = self.sym("mono_class_is_valuetype")?;
        let value_size: MonoClassValueSize = self.sym("mono_class_value_size")?;
        let get_type: MonoFieldGetType = self.sym("mono_field_get_type")?;
        // SAFETY: handles from the census; the vtable is
        // the runtime's own per-domain class slot.
        let vtable = unsafe { vtable_fn(self.domain as Ptr, class as Ptr) };
        if vtable.is_null() {
            return Err("the runtime returned no vtable for the class".to_string());
        }
        let ty = unsafe { get_type(field as Ptr) };
        let type_class = unsafe { get_type_class(ty) };
        let reference = !type_class.is_null() && unsafe { is_valuetype(type_class) == 0 };
        if reference {
            let mut slot: usize = 0;
            // SAFETY: the buffer is one pointer, the size
            // the accessor writes for a reference field.
            unsafe { get_value(vtable, field as Ptr, &mut slot as *mut usize as Ptr) };
            if slot == 0 {
                return Ok(Value::Null);
            }
            if entry.type_name == "System.String" {
                return Ok(
                    json!({"object": format!("{slot:#x}"), "string": read_mono_string(self, slot)?}),
                );
            }
            return Ok(json!({"object": format!("{slot:#x}")}));
        }
        let size = if !type_class.is_null() {
            let mut align = 0u32;
            // SAFETY: value size of a valuetype class.
            let size = unsafe { value_size(type_class, &mut align) };
            if size > 0 { size as usize } else { 0 }
        } else {
            primitive_size(&entry.type_name).unwrap_or(0)
        };
        if size == 0 || size > 16 {
            return Ok(
                json!({"unmaterialized": format!("static value of type {} is not materialized by the collector", entry.type_name)}),
            );
        }
        let mut buf = [0u8; 16];
        // SAFETY: the buffer covers the value size the
        // runtime itself reported for this field's type.
        unsafe { get_value(vtable, field as Ptr, buf.as_mut_ptr() as Ptr) };
        Ok(decode_scalar(&entry.type_name, &buf[..size]))
    }
}

/// Decode a scalar static value by its type name.
fn decode_scalar(type_name: &str, bytes: &[u8]) -> Value {
    fn le<const N: usize>(bytes: &[u8]) -> [u8; N] {
        let mut out = [0u8; N];
        out.copy_from_slice(&bytes[..N]);
        out
    }
    match type_name {
        "System.Boolean" => json!(bytes[0] != 0),
        "System.SByte" => json!(bytes[0] as i8),
        "System.Byte" => json!(bytes[0]),
        "System.Char" | "System.UInt16" => json!(u16::from_le_bytes(le(bytes))),
        "System.Int16" => json!(i16::from_le_bytes(le(bytes))),
        "System.Int32" => json!(i32::from_le_bytes(le(bytes))),
        "System.UInt32" => json!(u32::from_le_bytes(le(bytes))),
        "System.Int64" | "System.IntPtr" => json!(i64::from_le_bytes(le(bytes))),
        "System.UInt64" | "System.UIntPtr" => json!(u64::from_le_bytes(le(bytes))),
        "System.Single" => json!(f32::from_le_bytes(le(bytes))),
        "System.Double" => json!(f64::from_le_bytes(le(bytes))),
        _ => json!({"hex": bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()}),
    }
}

/// Read a Mono string object's content: the documented
/// object layout is vtable, sync block, then the length
/// (i32) and the UTF-16 code units inline.
fn read_mono_string(mono: &mut Mono, object: usize) -> Result<String, String> {
    let _ = mono;
    // SAFETY: `object` is a live string the runtime handed
    // back from a static field; the layout is the
    // runtime's own documented MonoString shape.
    unsafe {
        let length_ptr = (object as *const u8).add(16) as *const i32;
        let length = *length_ptr;
        if !(0..=1_000_000).contains(&length) {
            return Err("string length out of bounds".to_string());
        }
        let units_ptr = (object as *const u8).add(20) as *const u16;
        let units = std::slice::from_raw_parts(units_ptr, length as usize);
        Ok(String::from_utf16_lossy(units))
    }
}

impl super::Backend for Mono {
    fn attach(&mut self) -> Result<Handshake, String> {
        // The root domain is reachable from any thread;
        // mono_domain_get is per-thread and answers null
        // until this thread attaches, so the root domain
        // is the bootstrap.
        let root_get: MonoDomainGet = self.sym("mono_get_root_domain")?;
        // SAFETY: the root-domain getter is side-effect
        // free; a null answer means the runtime is not up.
        let domain = unsafe { root_get() };
        if domain.is_null() {
            return Err("mono_get_root_domain returned no domain".to_string());
        }
        self.domain = domain as usize;
        let attach: MonoThreadAttach = self.sym("mono_thread_attach")?;
        // SAFETY: attaching the collector's own thread to
        // the domain is the documented embedding step.
        let thread = unsafe { attach(domain) };
        if thread.is_null() {
            return Err("mono_thread_attach failed".to_string());
        }
        Ok(Handshake {
            runtime: "mono",
            detail: "Mono embedding API (mono_* exports)".to_string(),
        })
    }

    fn assemblies(&mut self) -> Result<Vec<AssemblyEntry>, String> {
        Ok(self
            .images()?
            .into_iter()
            .map(|(name, _)| AssemblyEntry { name })
            .collect())
    }

    fn classes(&mut self) -> Result<Vec<ClassEntry>, String> {
        self.build_classes()?;
        Ok(self.class_entries.clone())
    }

    fn fields(&mut self) -> Result<EnumOutcome<FieldEntry>, String> {
        self.build_classes()?;
        // fields_of walks the parent chain and labels each
        // field by its declaring class, so collecting it
        // per class and deduping by (declaring class, name)
        // yields the census exactly once per field. A
        // class whose own walk fails is skipped and
        // reported by name (defect D2), never fatal to
        // the census and never silently dropped.
        let mut out = Vec::new();
        let mut skipped = Vec::new();
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for &(_, class) in &self.classes.clone() {
            match self.fields_of(class) {
                Ok(fields) => {
                    for (_, entry) in fields {
                        if seen.insert((entry.class.clone(), entry.name.clone())) {
                            out.push(entry);
                        }
                    }
                }
                Err(_) => skipped.push(self.class_full_name(class)),
            }
        }
        Ok(EnumOutcome {
            entries: out,
            skipped,
        })
    }

    fn methods(&mut self) -> Result<EnumOutcome<MethodEntry>, String> {
        self.build_classes()?;
        let mut out = Vec::new();
        let mut skipped = Vec::new();
        let mut seen: HashSet<(String, String, u32)> = HashSet::new();
        for &(_, class) in &self.classes.clone() {
            match self.methods_of(class) {
                Ok(methods) => {
                    for (_, entry) in methods {
                        if seen.insert((entry.class.clone(), entry.name.clone(), entry.param_count))
                        {
                            out.push(entry);
                        }
                    }
                }
                Err(_) => skipped.push(self.class_full_name(class)),
            }
        }
        Ok(EnumOutcome {
            entries: out,
            skipped,
        })
    }

    fn instances(&mut self, class_full_name: &str) -> Result<InstancesResult, String> {
        let (target_image, target) = self.find_class_image(class_full_name)?;
        let object_class: MonoObjectGetClass = self.sym("mono_object_get_class")?;
        let array_length: MonoArrayLength = self.sym("mono_array_length")?;
        let array_addr: MonoArrayAddrWithSize = self.sym("mono_array_addr_with_size")?;
        let get_rank: MonoClassGetRank = self.sym("mono_class_get_rank")?;
        let get_element: MonoClassGetElementClass = self.sym("mono_class_get_element_class")?;
        let is_valuetype: MonoClassIsValuetype = self.sym("mono_class_is_valuetype")?;

        // Roots: the static reference fields of the
        // classes in the TARGET CLASS'S OWN IMAGE. The
        // bound is deliberate and named: game state roots
        // live in the game's own assemblies, while the
        // framework images' statics are an ocean of
        // side-effecting runtime state (touching every
        // mscorlib static from a foreign thread aborts
        // the runtime — measured on this lane's fixture).
        // Expansion still follows objects into any image:
        // a List<T> from mscorlib holding game objects is
        // walked through, it just isn't a root.
        let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
        let mut visited: HashSet<usize> = HashSet::new();
        let root_classes: Vec<usize> = {
            let mut v: Vec<usize> = self
                .classes
                .iter()
                .filter(|&&(image, _)| image == target_image)
                .map(|&(_, c)| c)
                .collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        for &class in &root_classes {
            let fields = self.fields_of(class)?;
            for (field, entry) in &fields {
                if entry.is_static && entry.offset >= 0 {
                    let raw = self.static_slot(class, *field, entry)?;
                    if raw != 0 {
                        queue.push_back((raw, 0));
                    }
                }
            }
        }

        let mut found: Vec<u64> = Vec::new();
        let mut truncated = false;
        while let Some((object, depth)) = queue.pop_front() {
            if !visited.insert(object) {
                continue;
            }
            if visited.len() > WALK_NODES_MAX {
                truncated = true;
                break;
            }
            // SAFETY: every queued pointer came from the
            // runtime's own static accessor or from a field
            // of an object the walk already holds; the
            // class word is the object's first field in the
            // documented MonoObject layout.
            let object_class_ptr = unsafe { object_class(object as Ptr) };
            if object_class_ptr.is_null() {
                continue;
            }
            let object_class = object_class_ptr as usize;
            if object_class == target {
                found.push(object as u64);
                if found.len() >= INSTANCES_MAX {
                    truncated = true;
                    break;
                }
            }
            if depth >= WALK_DEPTH_MAX {
                continue;
            }
            // SAFETY: rank/element accessors over a live class.
            let rank = unsafe { get_rank(object_class_ptr) };
            if rank > 0 {
                let element = unsafe { get_element(object_class_ptr) };
                if !element.is_null() && unsafe { is_valuetype(element) } == 0 {
                    let len = unsafe { array_length(object as Ptr) };
                    for i in 0..len.min(1_000_000) {
                        // SAFETY: element slots of a live
                        // reference array.
                        let slot = unsafe { array_addr(object as Ptr, 8, i) };
                        if slot.is_null() {
                            continue;
                        }
                        let child = unsafe { *(slot as *const usize) };
                        if child != 0 && !visited.contains(&child) {
                            queue.push_back((child, depth + 1));
                        }
                    }
                }
                continue;
            }
            // Expand through the object's own reference
            // fields (handles recomputed per class met).
            let Ok(handles) = self.fields_of(object_class) else {
                continue;
            };
            for (field, entry) in handles {
                if entry.is_static || entry.offset < 0 {
                    continue;
                }
                let get_type: MonoFieldGetType = self.sym("mono_field_get_type")?;
                let get_type_class: MonoTypeGetClass = self.sym("mono_type_get_class")?;
                // SAFETY: field handles from the census.
                let ty = unsafe { get_type(field as Ptr) };
                let type_class = unsafe { get_type_class(ty) };
                // mono_type_get_class answers for CLASS /
                // VALUETYPE / GENERICINST / array types but
                // returns null for the special STRING type
                // code; a string field is a reference and
                // is followed by name (its own fields are
                // all value types, so it is a leaf anyway).
                let follow = if type_class.is_null() {
                    entry.type_name == "System.String"
                } else {
                    unsafe { is_valuetype(type_class) == 0 }
                };
                if !follow {
                    continue;
                }
                // SAFETY: the slot is inside a live object
                // at the offset the runtime reported.
                let child =
                    unsafe { *((object as *const u8).add(entry.offset as usize) as *const usize) };
                if child != 0 && !visited.contains(&child) {
                    queue.push_back((child, depth + 1));
                }
            }
        }
        found.sort_unstable();
        Ok(InstancesResult {
            mechanism: "static_root_walk",
            bound: "roots are the static reference fields of the classes in the target class's own image; expansion follows reference fields and reference-array elements from those roots; objects reachable only from other images' statics, native roots, or stack locals are outside the walk",
            instances: found,
            truncated,
            visited: visited.len(),
        })
    }

    fn resolve_field(&mut self, class_full: &str, field_name: &str) -> Result<Value, String> {
        let class = self.find_class(class_full)?;
        let fields = self.fields_of(class)?;
        let (field, entry) = fields
            .into_iter()
            .find(|(_, e)| e.name == field_name)
            .ok_or_else(|| format!("class '{class_full}' has no field '{field_name}'"))?;
        if entry.is_static {
            let value = self.static_value(class, field, &entry)?;
            Ok(json!({
                "kind": "field",
                "class": class_full,
                "name": entry.name,
                "type": entry.type_name,
                "is_static": true,
                "mechanism": "mono_field_static_get_value",
                "value": value,
            }))
        } else {
            Ok(json!({
                "kind": "field",
                "class": class_full,
                "name": entry.name,
                "type": entry.type_name,
                "is_static": false,
                "offset": entry.offset,
            }))
        }
    }

    fn resolve_method(&mut self, class_full: &str, method_name: &str) -> Result<Value, String> {
        let class = self.find_class(class_full)?;
        let compile: MonoCompileMethod = self.sym("mono_compile_method")?;
        let methods = self.methods_of(class)?;
        let (method, entry) = methods
            .into_iter()
            .find(|(_, e)| e.name == method_name)
            .ok_or_else(|| format!("class '{class_full}' has no method '{method_name}'"))?;
        // SAFETY: mono_compile_method is the documented
        // embedding route to a method's native entry point.
        let address = unsafe { compile(method as Ptr) };
        if address.is_null() {
            return Err(format!(
                "the runtime returned no code address for '{class_full}.{method_name}'"
            ));
        }
        Ok(json!({
            "kind": "method",
            "class": class_full,
            "name": entry.name,
            "param_count": entry.param_count,
            "return_type": entry.return_type,
            "mechanism": "mono_compile_method",
            "address": format!("{:#x}", address as usize),
        }))
    }
}

/// The raw pointer a static reference field holds, for
/// the walk's roots (static_value's JSON is for callers;
/// the walk needs the number itself).
impl Mono {
    fn static_slot(
        &mut self,
        class: usize,
        field: usize,
        entry: &FieldEntry,
    ) -> Result<usize, String> {
        let get_type: MonoFieldGetType = self.sym("mono_field_get_type")?;
        let get_type_class: MonoTypeGetClass = self.sym("mono_type_get_class")?;
        let is_valuetype: MonoClassIsValuetype = self.sym("mono_class_is_valuetype")?;
        // SAFETY: field handles from the census.
        let ty = unsafe { get_type(field as Ptr) };
        let type_class = unsafe { get_type_class(ty) };
        if type_class.is_null() || unsafe { is_valuetype(type_class) } != 0 {
            return Ok(0);
        }
        let vtable_fn: MonoClassVtable = self.sym("mono_class_vtable")?;
        let get_value: MonoFieldStaticGetValue = self.sym("mono_field_static_get_value")?;
        let vtable = unsafe { vtable_fn(self.domain as Ptr, class as Ptr) };
        if vtable.is_null() {
            return Ok(0);
        }
        let mut slot: usize = 0;
        // SAFETY: one pointer of buffer for a reference field.
        unsafe { get_value(vtable, field as Ptr, &mut slot as *mut usize as Ptr) };
        let _ = entry;
        Ok(slot)
    }
}
