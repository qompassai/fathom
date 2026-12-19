//! IL2CPP backend: enumeration and resolution through
//! IL2CPP's public `il2cpp_*` exports (the scripting
//! runtime API documented in `il2cpp-api-functions.h`),
//! resolved with `dlsym` from the target's own
//! GameAssembly.
//!
//! Instance finding uses the runtime's liveness
//! calculation — the same public mechanism Unity's own
//! memory profiler drives — but the collector supplies
//! the roots itself: every live object any static
//! field holds, in every image (the runtime's own
//! from-statics calculation skips corlib classes, and
//! on a runtime whose game classes have not run their
//! initializers yet its root set is empty — defect
//! D1). Each root is checked against the filter and
//! fed to a from-root calculation; the from-statics
//! calculation runs as a second arm. The bound is in
//! the mechanism name (`liveness_static_roots`):
//! objects reachable only from a root no static field
//! holds (a native scene-graph slot, a stack local)
//! are outside it.
//! Method resolution reads the `methodPointer` field —
//! the first field of `MethodInfo` in the shipped
//! `il2cpp-class-internals.h` layout. Static field reads
//! go through `il2cpp_field_static_get_value`.

use std::ffi::{CString, c_char, c_void};
use std::os::raw::c_int;

use serde_json::{Value, json};

use super::{
    AssemblyEntry, ClassEntry, EnumOutcome, FieldEntry, Handshake, INSTANCES_MAX, InstancesResult,
    MethodEntry, Symbols, cstr, full_name, split_full_name,
};

type Ptr = *mut c_void;
type CPtr = *const c_void;

type Il2CppDomainGet = unsafe extern "C" fn() -> Ptr;
type Il2CppThreadAttach = unsafe extern "C" fn(Ptr) -> Ptr;
type Il2CppDomainGetAssemblies = unsafe extern "C" fn(Ptr, *mut usize) -> *const CPtr;
type Il2CppAssemblyGetImage = unsafe extern "C" fn(CPtr) -> CPtr;
type Il2CppImageGetName = unsafe extern "C" fn(CPtr) -> *const c_char;
type Il2CppImageGetClassCount = unsafe extern "C" fn(CPtr) -> usize;
type Il2CppImageGetClass = unsafe extern "C" fn(CPtr, usize) -> CPtr;
type Il2CppClassGetName = unsafe extern "C" fn(Ptr) -> *const c_char;
type Il2CppClassGetFields = unsafe extern "C" fn(Ptr, *mut Ptr) -> Ptr;
type Il2CppClassGetMethods = unsafe extern "C" fn(Ptr, *mut Ptr) -> CPtr;
type Il2CppClassGetParent = unsafe extern "C" fn(Ptr) -> Ptr;
type Il2CppClassFromName = unsafe extern "C" fn(CPtr, *const c_char, *const c_char) -> Ptr;
type Il2CppClassFromType = unsafe extern "C" fn(CPtr) -> Ptr;
type Il2CppClassValueSize = unsafe extern "C" fn(Ptr, *mut u32) -> i32;
type Il2CppFieldGetName = unsafe extern "C" fn(Ptr) -> *const c_char;
type Il2CppFieldGetType = unsafe extern "C" fn(Ptr) -> CPtr;
type Il2CppFieldGetOffset = unsafe extern "C" fn(Ptr) -> usize;
type Il2CppFieldGetFlags = unsafe extern "C" fn(Ptr) -> c_int;
type Il2CppFieldStaticGetValue = unsafe extern "C" fn(Ptr, Ptr);
type Il2CppTypeGetName = unsafe extern "C" fn(CPtr) -> *mut c_char;
type Il2CppFree = unsafe extern "C" fn(Ptr);
type Il2CppMethodGetName = unsafe extern "C" fn(CPtr) -> *const c_char;
type Il2CppMethodGetParamCount = unsafe extern "C" fn(CPtr) -> u32;
type Il2CppMethodGetReturnType = unsafe extern "C" fn(CPtr) -> CPtr;

type LivenessCallback = extern "C" fn(*mut Ptr, c_int, Ptr);
type LivenessReallocate = extern "C" fn(Ptr, usize, Ptr) -> Ptr;
type Il2CppLivenessAllocate =
    unsafe extern "C" fn(Ptr, c_int, LivenessCallback, Ptr, LivenessReallocate) -> Ptr;
type Il2CppLivenessFromStatics = unsafe extern "C" fn(Ptr);
type Il2CppLivenessFromRoot = unsafe extern "C" fn(Ptr, Ptr);
type Il2CppLivenessFinalize = unsafe extern "C" fn(Ptr);
type Il2CppLivenessFree = unsafe extern "C" fn(Ptr);
type Il2CppClassIsAssignableFrom = unsafe extern "C" fn(Ptr, Ptr) -> bool;
type Il2CppClassIsValuetype = unsafe extern "C" fn(CPtr) -> bool;
type Il2CppArrayClassGet = unsafe extern "C" fn(Ptr, u32) -> Ptr;
type Il2CppClassGetStaticFieldData = unsafe extern "C" fn(CPtr) -> Ptr;

const FIELD_ATTRIBUTE_STATIC: u32 = 0x0010;

/// ECMA-335 primitive sizes by full type name (the
/// fallback size route for a scalar static whose class
/// reports no value size).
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

pub struct Il2Cpp {
    symbols: Symbols,
    domain: usize,
    /// (image name, image) pairs, built once.
    images: Vec<(String, usize)>,
    /// (full name, class) pairs from the latest
    /// classes() census, in census order. The fields
    /// and methods censuses iterate these handles
    /// directly: re-resolving each class by name fails
    /// on nested and generic helper classes, whose
    /// census names are flat (defect D2).
    class_index: Vec<(String, usize)>,
}

/// Shared state for one static-root census: the
/// class-pointer set candidates are validated
/// against, the process's readable mappings, and the
/// roots admitted so far.
#[derive(Default)]
struct RootCensus {
    known: std::collections::HashSet<usize>,
    readable: Vec<(u64, u64)>,
    seen: std::collections::HashSet<u64>,
    roots: Vec<u64>,
}

impl RootCensus {
    /// Admit one candidate root: it must point into
    /// a readable mapping of this process, and its
    /// header word must be a class the census knows.
    fn push(&mut self, candidate: u64) {
        if candidate == 0 || !self.seen.insert(candidate) {
            return;
        }
        if !self
            .readable
            .iter()
            .any(|(lo, hi)| candidate >= *lo && candidate + 8 <= *hi)
        {
            return;
        }
        // SAFETY: the candidate points into a
        // readable mapping of this process; its first
        // word is either a class pointer or the value
        // is not an object the collector may touch —
        // the known-class check separates the two.
        let header = unsafe { *(candidate as *const usize) };
        if self.known.contains(&header) {
            self.roots.push(candidate);
        }
    }
}

impl Il2Cpp {
    pub fn new() -> Self {
        Il2Cpp {
            symbols: Symbols::new(),
            domain: 0,
            images: Vec::new(),
            class_index: Vec::new(),
        }
    }

    fn sym<T>(&mut self, name: &'static str) -> Result<T, String>
    where
        T: Copy,
    {
        let addr = self.symbols.get(name)?;
        // SAFETY: `addr` is the address of the named
        // public il2cpp export; callers transmute only to
        // that export's documented signature.
        Ok(unsafe { std::mem::transmute_copy::<usize, T>(&addr) })
    }

    fn build_images(&mut self) -> Result<(), String> {
        if !self.images.is_empty() {
            return Ok(());
        }
        let get_assemblies: Il2CppDomainGetAssemblies = self.sym("il2cpp_domain_get_assemblies")?;
        let get_image: Il2CppAssemblyGetImage = self.sym("il2cpp_assembly_get_image")?;
        let get_name: Il2CppImageGetName = self.sym("il2cpp_image_get_name")?;
        let mut count = 0usize;
        // SAFETY: domain handle from il2cpp_domain_get;
        // the assembly array is runtime-owned.
        let assemblies = unsafe { get_assemblies(self.domain as Ptr, &mut count) };
        if assemblies.is_null() {
            return Err("il2cpp_domain_get_assemblies returned nothing".to_string());
        }
        for i in 0..count {
            // SAFETY: indices inside the reported count.
            let assembly = unsafe { *assemblies.add(i) };
            let image = unsafe { get_image(assembly) };
            if image.is_null() {
                continue;
            }
            let name = unsafe { cstr(get_name(image)) };
            self.images.push((name, image as usize));
        }
        Ok(())
    }

    fn type_name(&mut self, ty: CPtr) -> Result<String, String> {
        if ty.is_null() {
            return Ok(String::new());
        }
        let get_name: Il2CppTypeGetName = self.sym("il2cpp_type_get_name")?;
        let free: Il2CppFree = self.sym("il2cpp_free")?;
        // SAFETY: the type handle is runtime-owned; the
        // returned string is caller-freed per the API docs.
        let raw = unsafe { get_name(ty) };
        let text = unsafe { cstr(raw as *const c_char) };
        if !raw.is_null() {
            unsafe { free(raw as Ptr) };
        }
        Ok(text)
    }

    /// The fields one class itself declares (no
    /// parent walk), each labelled by that class.
    fn fields_of_own(&mut self, class: usize) -> Result<Vec<(usize, FieldEntry)>, String> {
        let get_fields: Il2CppClassGetFields = self.sym("il2cpp_class_get_fields")?;
        let get_name: Il2CppFieldGetName = self.sym("il2cpp_field_get_name")?;
        let get_type: Il2CppFieldGetType = self.sym("il2cpp_field_get_type")?;
        let get_offset: Il2CppFieldGetOffset = self.sym("il2cpp_field_get_offset")?;
        let get_flags: Il2CppFieldGetFlags = self.sym("il2cpp_field_get_flags")?;
        let class_name = {
            let get_cname: Il2CppClassGetName = self.sym("il2cpp_class_get_name")?;
            let get_cns: Il2CppClassGetName = self.sym("il2cpp_class_get_namespace")?;
            // SAFETY: class handles from the census.
            let n = unsafe { cstr(get_cname(class as Ptr)) };
            let ns = unsafe { cstr(get_cns(class as Ptr)) };
            full_name(&ns, &n)
        };
        let mut out = Vec::new();
        let mut iter: Ptr = std::ptr::null_mut();
        // SAFETY: the documented iterator protocol.
        loop {
            let field = unsafe { get_fields(class as Ptr, &mut iter) };
            if field.is_null() {
                break;
            }
            let name = unsafe { cstr(get_name(field)) };
            let type_text = self.type_name(unsafe { get_type(field) })?;
            let raw_offset = unsafe { get_offset(field) };
            // Thread-static slots report the runtime's
            // -1 sentinel widened to size_t; fold it
            // back to a signed offset.
            let offset = if raw_offset > (i64::MAX as usize) {
                -1
            } else {
                raw_offset as i64
            };
            let flags = unsafe { get_flags(field) } as u32;
            out.push((
                field as usize,
                FieldEntry {
                    class: class_name.clone(),
                    name,
                    type_name: type_text,
                    offset,
                    flags,
                    is_static: flags & FIELD_ATTRIBUTE_STATIC != 0,
                },
            ));
        }
        Ok(out)
    }

    fn fields_of(&mut self, class: usize) -> Result<Vec<(usize, FieldEntry)>, String> {
        let get_parent: Il2CppClassGetParent = self.sym("il2cpp_class_get_parent")?;
        let mut out = Vec::new();
        let mut current = class;
        while current != 0 {
            out.extend(self.fields_of_own(current)?);
            current = unsafe { get_parent(current as Ptr) } as usize;
        }
        Ok(out)
    }

    fn methods_of(&mut self, class: usize) -> Result<Vec<(usize, MethodEntry)>, String> {
        let get_methods: Il2CppClassGetMethods = self.sym("il2cpp_class_get_methods")?;
        let get_parent: Il2CppClassGetParent = self.sym("il2cpp_class_get_parent")?;
        let get_name: Il2CppMethodGetName = self.sym("il2cpp_method_get_name")?;
        let get_params: Il2CppMethodGetParamCount = self.sym("il2cpp_method_get_param_count")?;
        let get_return: Il2CppMethodGetReturnType = self.sym("il2cpp_method_get_return_type")?;
        let mut out = Vec::new();
        let mut current = class;
        while current != 0 {
            let class_name = {
                let get_cname: Il2CppClassGetName = self.sym("il2cpp_class_get_name")?;
                let get_cns: Il2CppClassGetName = self.sym("il2cpp_class_get_namespace")?;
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
                let params = unsafe { get_params(method) };
                let ret = self.type_name(unsafe { get_return(method) })?;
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
        self.build_images()?;
        let from_name: Il2CppClassFromName = self.sym("il2cpp_class_from_name")?;
        let (namespace, name) = split_full_name(full);
        let c_ns = CString::new(namespace).unwrap_or_default();
        let c_name = CString::new(name).unwrap_or_default();
        for (_, image) in &self.images {
            // SAFETY: image handles from the census; the
            // lookup is the runtime's own name resolution.
            let class = unsafe { from_name(*image as CPtr, c_ns.as_ptr(), c_name.as_ptr()) };
            if !class.is_null() {
                return Ok(class as usize);
            }
        }
        Err(format!("class '{full}' is not loaded in this runtime"))
    }

    /// One allocate -> calculate -> finalize -> free
    /// liveness cycle, filtered to `class`, appending
    /// the delivered objects to `found`. With a root,
    /// the calculation runs from that root; without
    /// one, it runs from statics (the runtime's own
    /// root set).
    fn liveness_cycle(
        &mut self,
        class: usize,
        root: Option<u64>,
        found: &mut Vec<u64>,
    ) -> Result<(), String> {
        let allocate: Il2CppLivenessAllocate = self.sym("il2cpp_unity_liveness_allocate_struct")?;
        let from_statics: Il2CppLivenessFromStatics =
            self.sym("il2cpp_unity_liveness_calculation_from_statics")?;
        let from_root: Il2CppLivenessFromRoot =
            self.sym("il2cpp_unity_liveness_calculation_from_root")?;
        let finalize: Il2CppLivenessFinalize = self.sym("il2cpp_unity_liveness_finalize")?;
        let free: Il2CppLivenessFree = self.sym("il2cpp_unity_liveness_free_struct")?;
        // SAFETY: the liveness contract — the state is
        // allocated filtered to the class, calculated,
        // finalized, and freed; `found` outlives the
        // calculation on the caller's stack frame and
        // is the callback's userdata throughout.
        let state = unsafe {
            allocate(
                class as Ptr,
                INSTANCES_MAX as c_int,
                liveness_collect,
                found as *mut Vec<u64> as Ptr,
                liveness_reallocate,
            )
        };
        if state.is_null() {
            return Err("il2cpp_unity_liveness_allocate_struct returned no state".to_string());
        }
        // SAFETY: from_root takes (root, state) per the
        // shipped header; from_statics takes (state).
        unsafe {
            match root {
                Some(root) => from_root(root as Ptr, state),
                None => from_statics(state),
            }
            finalize(state);
            free(state);
        }
        Ok(())
    }

    /// Every live object a static field currently
    /// holds, across every class in every image — the
    /// root set the runtime's own from-statics
    /// calculation cannot see whole (it skips corlib
    /// classes by design, and classes whose fields
    /// were never set up contribute nothing to it).
    /// Reference fields contribute their value
    /// directly (a held string is an instance of
    /// System.String even though it roots no graph);
    /// value-type fields are walked for the references
    /// they contain. Every candidate is validated
    /// before it is trusted as a root: it must point
    /// into a readable mapping of this process, and
    /// its header word must be a class the census
    /// knows (an image class, an ancestor, or an
    /// array class of one).
    fn static_roots(&mut self) -> Result<Vec<u64>, String> {
        <Self as super::Backend>::classes(self)?;
        let get_parent: Il2CppClassGetParent = self.sym("il2cpp_class_get_parent")?;
        let array_class_get: Il2CppArrayClassGet = self.sym("il2cpp_array_class_get")?;
        let index = self.class_index.clone();
        let mut census = RootCensus::default();
        for (_, class) in &index {
            let mut current = *class;
            while current != 0 {
                if !census.known.insert(current) {
                    break;
                }
                // SAFETY: class handles from the census.
                current = unsafe { get_parent(current as Ptr) } as usize;
            }
            for rank in 1..=2u32 {
                // SAFETY: the array class for a census
                // class at a small rank, per the API.
                let array_class = unsafe { array_class_get(*class as Ptr, rank) };
                if !array_class.is_null() {
                    census.known.insert(array_class as usize);
                }
            }
        }

        if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
            for line in maps.lines() {
                let mut parts = line.split_whitespace();
                let (Some(range), Some(perms)) = (parts.next(), parts.next()) else {
                    continue;
                };
                if !perms.starts_with('r') {
                    continue;
                }
                let mut ends = range.split('-');
                let (Some(lo), Some(hi)) = (ends.next(), ends.next()) else {
                    continue;
                };
                if let (Ok(lo), Ok(hi)) = (u64::from_str_radix(lo, 16), u64::from_str_radix(hi, 16))
                {
                    census.readable.push((lo, hi));
                }
            }
        }
        let get_static_data: Il2CppClassGetStaticFieldData =
            self.sym("il2cpp_class_get_static_field_data")?;
        let mut seen_classes: std::collections::HashSet<usize> = std::collections::HashSet::new();
        for (_, class) in &index {
            let mut current = *class;
            while current != 0 {
                if !seen_classes.insert(current) {
                    break;
                }
                // A class whose statics were never
                // materialized has no static field data
                // — and reading a value from it faults
                // inside the runtime (measured: the open
                // generic definition
                // EmptyInternalEnumerator`1, whose
                // statics exist only per closed
                // instantiation). Such a class holds no
                // roots; skip it by its own pointer,
                // never by name.
                // SAFETY: class handles from the census.
                let statics = unsafe { get_static_data(current as CPtr) };
                if !statics.is_null() {
                    for (field, entry) in self.fields_of_own(current)? {
                        if !entry.is_static || entry.offset < 0 {
                            continue;
                        }
                        self.roots_from_field(field, &mut census)?;
                    }
                }
                // SAFETY: class handles from the census.
                current = unsafe { get_parent(current as Ptr) } as usize;
            }
        }
        Ok(census.roots)
    }

    /// The roots one static field contributes: its
    /// reference value, or — for a value-type field —
    /// every reference inside the value.
    fn roots_from_field(&mut self, field: usize, census: &mut RootCensus) -> Result<(), String> {
        let get_value: Il2CppFieldStaticGetValue = self.sym("il2cpp_field_static_get_value")?;
        let get_type: Il2CppFieldGetType = self.sym("il2cpp_field_get_type")?;
        let from_type: Il2CppClassFromType = self.sym("il2cpp_class_from_type")?;
        let is_valuetype: Il2CppClassIsValuetype = self.sym("il2cpp_class_is_valuetype")?;
        // SAFETY: field handle from the census.
        let ty = unsafe { get_type(field as Ptr) };
        if ty.is_null() {
            return Ok(());
        }
        // SAFETY: the type handle is runtime-owned.
        let class = unsafe { from_type(ty) };
        if class.is_null() {
            return Ok(());
        }
        if unsafe { is_valuetype(class) } {
            // Value-type static: read the value whole
            // (bounded) and walk it for references.
            let value_size: Il2CppClassValueSize = self.sym("il2cpp_class_value_size")?;
            let mut align = 0u32;
            // SAFETY: value size of the field's type.
            let size = unsafe { value_size(class, &mut align) };
            if size <= 0 || size > 1024 {
                return Ok(());
            }
            let mut buf = vec![0u8; size as usize];
            // SAFETY: the buffer covers the value size
            // the runtime reported for this type.
            unsafe { get_value(field as Ptr, buf.as_mut_ptr() as Ptr) };
            self.roots_in_value(class as usize, &buf, 0, census)
        } else {
            let mut slot = 0usize;
            // SAFETY: a reference value is one pointer;
            // the buffer is exactly that wide.
            unsafe { get_value(field as Ptr, &mut slot as *mut usize as Ptr) };
            if slot != 0 {
                census.push(slot as u64);
            }
            Ok(())
        }
    }

    /// Walk one value-type value's bytes for the
    /// references it contains. Member offsets in an
    /// unboxed value are the runtime's object-relative
    /// offsets less the object header (16 bytes) — the
    /// adjustment the runtime's own liveness code
    /// applies when it descends into a struct.
    /// Candidates are validated on admission
    /// (RootCensus::push), so a misread offset can
    /// cost a root, never invent one.
    fn roots_in_value(
        &mut self,
        class: usize,
        bytes: &[u8],
        depth: usize,
        census: &mut RootCensus,
    ) -> Result<(), String> {
        if depth > 4 {
            return Ok(());
        }
        let get_type: Il2CppFieldGetType = self.sym("il2cpp_field_get_type")?;
        let from_type: Il2CppClassFromType = self.sym("il2cpp_class_from_type")?;
        let is_valuetype: Il2CppClassIsValuetype = self.sym("il2cpp_class_is_valuetype")?;
        for (field, entry) in self.fields_of(class)? {
            if entry.is_static || entry.offset < 16 {
                continue;
            }
            let at = (entry.offset - 16) as usize;
            // SAFETY: field handle from the census.
            let ty = unsafe { get_type(field as Ptr) };
            if ty.is_null() {
                continue;
            }
            // SAFETY: the type handle is runtime-owned.
            let member_class = unsafe { from_type(ty) };
            if member_class.is_null() {
                continue;
            }
            if unsafe { is_valuetype(member_class) } {
                let value_size: Il2CppClassValueSize = self.sym("il2cpp_class_value_size")?;
                let mut align = 0u32;
                // SAFETY: value size of the member type.
                let size = unsafe { value_size(member_class, &mut align) };
                if size > 0 && at + size as usize <= bytes.len() {
                    let inner = bytes[at..at + size as usize].to_vec();
                    self.roots_in_value(member_class as usize, &inner, depth + 1, census)?;
                }
            } else if at + 8 <= bytes.len() {
                let slot = usize::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
                if slot != 0 {
                    census.push(slot as u64);
                }
            }
        }
        Ok(())
    }

    fn static_value(&mut self, field: usize, entry: &FieldEntry) -> Result<Value, String> {
        let get_value: Il2CppFieldStaticGetValue = self.sym("il2cpp_field_static_get_value")?;
        let get_type: Il2CppFieldGetType = self.sym("il2cpp_field_get_type")?;
        let from_type: Il2CppClassFromType = self.sym("il2cpp_class_from_type")?;
        let value_size: Il2CppClassValueSize = self.sym("il2cpp_class_value_size")?;
        // SAFETY: field handle from the census.
        let ty = unsafe { get_type(field as Ptr) };
        let class = unsafe { from_type(ty) };
        let mut align = 0u32;
        let size = if class.is_null() {
            0
        } else {
            // SAFETY: value size of the field's type class.
            unsafe { value_size(class, &mut align) }
        };
        // A value size equal to the pointer size with a
        // class type behind it is a reference in IL2CPP's
        // statics layout only when the type is not a
        // valuetype; the runtime does not hand us an
        // is-valuetype bit through this surface, so the
        // discriminator is the type name's shape: value
        // types in the System namespace with a known
        // scalar size decode as scalars, everything else
        // pointer-sized decodes as a reference.
        let scalar = matches!(
            entry.type_name.as_str(),
            "System.Boolean"
                | "System.SByte"
                | "System.Byte"
                | "System.Char"
                | "System.Int16"
                | "System.UInt16"
                | "System.Int32"
                | "System.UInt32"
                | "System.Single"
                | "System.Int64"
                | "System.UInt64"
                | "System.Double"
                | "System.IntPtr"
                | "System.UIntPtr"
        );
        // A scalar whose class reports no value size still
        // decodes: its size is fixed by the type itself.
        let size = if size <= 0 && scalar {
            primitive_size(&entry.type_name).unwrap_or(0) as i32
        } else {
            size
        };
        if size <= 0 || size > 16 {
            return Ok(
                json!({"unmaterialized": format!("static value of type {} is not materialized by the collector", entry.type_name)}),
            );
        }
        let mut buf = [0u8; 16];
        // SAFETY: the buffer covers the value size the
        // runtime itself reported for this field's type.
        unsafe { get_value(field as Ptr, buf.as_mut_ptr() as Ptr) };
        if !scalar && size == 8 {
            let slot = usize::from_le_bytes(buf[..8].try_into().expect("8 bytes"));
            if slot == 0 {
                return Ok(Value::Null);
            }
            return Ok(json!({"object": format!("{slot:#x}")}));
        }
        Ok(decode_scalar(&entry.type_name, &buf[..size as usize]))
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

extern "C" fn liveness_collect(objects: *mut Ptr, size: c_int, userdata: Ptr) {
    // SAFETY: the callback contract hands us an array of
    // `size` live object pointers and our own userdata
    // (a &mut Vec<u64> smuggled as a pointer, kept alive
    // by the caller for the calculation's duration).
    unsafe {
        let found = &mut *(userdata as *mut Vec<u64>);
        for i in 0..size.max(0) as usize {
            let object = *objects.add(i);
            if !object.is_null() {
                found.push(object as u64);
            }
        }
    }
}

extern "C" fn liveness_reallocate(ptr: Ptr, size: usize, _userdata: Ptr) -> Ptr {
    // SAFETY: the runtime's allocator contract — malloc
    // for a null pointer, realloc otherwise; the runtime
    // frees through the same allocator family.
    unsafe {
        if ptr.is_null() {
            libc::malloc(size)
        } else {
            libc::realloc(ptr, size)
        }
    }
}

impl super::Backend for Il2Cpp {
    fn attach(&mut self) -> Result<Handshake, String> {
        let domain_get: Il2CppDomainGet = self.sym("il2cpp_domain_get")?;
        // SAFETY: the domain getter is side-effect free; a
        // null domain means the runtime is not up (yet) —
        // notably, GameAssembly loads after a preloaded
        // collector, so this is also the not-yet answer.
        let domain = unsafe { domain_get() };
        if domain.is_null() {
            return Err("il2cpp_domain_get returned no domain".to_string());
        }
        self.domain = domain as usize;
        let attach: Il2CppThreadAttach = self.sym("il2cpp_thread_attach")?;
        // SAFETY: attaching the collector's own thread is
        // the documented step before any runtime call.
        let thread = unsafe { attach(domain) };
        if thread.is_null() {
            return Err("il2cpp_thread_attach failed".to_string());
        }
        Ok(Handshake {
            runtime: "il2cpp",
            detail: "IL2CPP public API (il2cpp_* exports)".to_string(),
        })
    }

    fn assemblies(&mut self) -> Result<Vec<AssemblyEntry>, String> {
        self.build_images()?;
        Ok(self
            .images
            .iter()
            .map(|(name, _)| AssemblyEntry { name: name.clone() })
            .collect())
    }

    fn classes(&mut self) -> Result<Vec<ClassEntry>, String> {
        self.build_images()?;
        let get_count: Il2CppImageGetClassCount = self.sym("il2cpp_image_get_class_count")?;
        let get_class: Il2CppImageGetClass = self.sym("il2cpp_image_get_class")?;
        let get_cname: Il2CppClassGetName = self.sym("il2cpp_class_get_name")?;
        let get_cns: Il2CppClassGetName = self.sym("il2cpp_class_get_namespace")?;
        let get_fields: Il2CppClassGetFields = self.sym("il2cpp_class_get_fields")?;
        let get_methods: Il2CppClassGetMethods = self.sym("il2cpp_class_get_methods")?;
        self.class_index.clear();
        let mut out = Vec::new();
        for (assembly, image) in &self.images {
            // SAFETY: image handles from the census; class
            // indices inside the reported count.
            let count = unsafe { get_count(*image as CPtr) };
            for i in 0..count {
                let class = unsafe { get_class(*image as CPtr, i) };
                if class.is_null() {
                    continue;
                }
                let name = unsafe { cstr(get_cname(class as Ptr)) };
                let namespace = unsafe { cstr(get_cns(class as Ptr)) };
                // Own-member counts only (the class's own
                // iterator, no parent walk): the census
                // counts what the class itself declares.
                let mut field_count = 0usize;
                let mut iter: Ptr = std::ptr::null_mut();
                while !unsafe { get_fields(class as Ptr, &mut iter) }.is_null() {
                    field_count += 1;
                }
                let mut method_count = 0usize;
                let mut iter: Ptr = std::ptr::null_mut();
                while !unsafe { get_methods(class as Ptr, &mut iter) }.is_null() {
                    method_count += 1;
                }
                self.class_index
                    .push((full_name(&namespace, &name), class as usize));
                out.push(ClassEntry {
                    assembly: assembly.clone(),
                    namespace: namespace.clone(),
                    name: name.clone(),
                    full_name: full_name(&namespace, &name),
                    field_count,
                    method_count,
                });
            }
        }
        Ok(out)
    }

    fn fields(&mut self) -> Result<EnumOutcome<FieldEntry>, String> {
        self.classes()?;
        let mut out = Vec::new();
        let mut skipped = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (full_name, class) in self.class_index.clone() {
            match self.fields_of(class) {
                Ok(fields) => {
                    for (_, field) in fields {
                        if seen.insert((field.class.clone(), field.name.clone())) {
                            out.push(field);
                        }
                    }
                }
                Err(_) => skipped.push(full_name),
            }
        }
        Ok(EnumOutcome {
            entries: out,
            skipped,
        })
    }

    fn methods(&mut self) -> Result<EnumOutcome<MethodEntry>, String> {
        self.classes()?;
        let mut out = Vec::new();
        let mut skipped = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (full_name, class) in self.class_index.clone() {
            match self.methods_of(class) {
                Ok(methods) => {
                    for (_, method) in methods {
                        if seen.insert((
                            method.class.clone(),
                            method.name.clone(),
                            method.param_count,
                        )) {
                            out.push(method);
                        }
                    }
                }
                Err(_) => skipped.push(full_name),
            }
        }
        Ok(EnumOutcome {
            entries: out,
            skipped,
        })
    }

    fn instances(&mut self, class_full_name: &str) -> Result<InstancesResult, String> {
        let class = self.find_class(class_full_name)?;
        // The runtime's own from-statics calculation is
        // one arm of the search, not the whole of it.
        // Measured on a real player (defect D1): the
        // calculation skips corlib classes by design,
        // and on a runtime whose game classes have not
        // run their class initializers yet every other
        // class's statics are still zero, so its root
        // set is empty and it returns nothing for every
        // class. The collector therefore censuses the
        // static roots itself — every live object any
        // static field holds, in every image, corlib
        // included — checks each root against the
        // filter directly (the from-root calculation
        // never reports its own root), and drives the
        // same calculation from each root.
        let roots = self.static_roots()?;
        let mut found: Vec<u64> = Vec::new();
        self.liveness_cycle(class, None, &mut found)?;
        let assignable: Il2CppClassIsAssignableFrom =
            self.sym("il2cpp_class_is_assignable_from")?;
        let mut walked: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut truncated = false;
        for root in &roots {
            // SAFETY: roots were validated against the
            // census's class set when collected; the
            // header word is the object's class.
            let root_class = unsafe { *(*root as *const usize) };
            if unsafe { assignable(class as Ptr, root_class as Ptr) } {
                found.push(*root);
            }
            if walked.insert(*root) {
                let mark = found.len();
                self.liveness_cycle(class, Some(*root), &mut found)?;
                for object in &found[mark..] {
                    walked.insert(*object);
                }
            }
            if found.len() >= INSTANCES_MAX {
                truncated = true;
                break;
            }
        }
        found.sort_unstable();
        found.dedup();
        if found.len() > INSTANCES_MAX {
            found.truncate(INSTANCES_MAX);
            truncated = true;
        }
        Ok(InstancesResult {
            mechanism: "liveness_static_roots",
            bound: "the runtime's liveness calculation driven from every live static root in every image (corlib included), plus the runtime's own from-statics calculation; objects reachable only from roots no static field holds (native scene-graph slots, stack locals) are outside it",
            instances: found,
            truncated,
            visited: roots.len(),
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
            let value = self.static_value(field, &entry)?;
            Ok(json!({
                "kind": "field",
                "class": class_full,
                "name": entry.name,
                "type": entry.type_name,
                "is_static": true,
                "mechanism": "il2cpp_field_static_get_value",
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
        let methods = self.methods_of(class)?;
        let (method, entry) = methods
            .into_iter()
            .find(|(_, e)| e.name == method_name)
            .ok_or_else(|| format!("class '{class_full}' has no method '{method_name}'"))?;
        // SAFETY: MethodInfo's first field is its
        // methodPointer in the shipped internals layout;
        // the read is one pointer at the handle's base.
        let address = unsafe { *(method as *const usize) };
        if address == 0 {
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
            "mechanism": "il2cpp MethodInfo.methodPointer",
            "address": format!("{address:#x}"),
        }))
    }
}
