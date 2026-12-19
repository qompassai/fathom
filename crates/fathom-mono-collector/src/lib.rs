//! fathom-mono-collector: the seat-only Mono/IL2CPP runtime
//! collector (Cheat Engine programme design §4, lane L5).
//!
//! A small estate-written cdylib loaded into a seat target
//! (LD_PRELOAD by the seat harness that launches the
//! target). It speaks a versioned length-prefixed JSON
//! protocol (`fathom-mono-collector/1`) over a Unix socket
//! whose path arrives in the `FATHOM_MONO_COLLECTOR_SOCKET`
//! environment variable; without that variable the library
//! is inert — it opens no socket and touches no runtime.
//! The socket path is the seat confinement: the collector
//! exists only where the seat put it.
//!
//! Enumeration runs through the runtime's own public
//! embedding surface — the Mono embedding API or IL2CPP's
//! `il2cpp_*` exports, both documented public APIs of
//! those runtimes — resolved with `dlsym` at first use
//! (the global scope first, then the loaded object's
//! own handle: a Unity player loads its GameAssembly
//! RTLD_LOCAL, outside the global scope), so one
//! collector serves either runtime. Fathom's `mono_*`
//! tools are the only client.
//!
//! The library never writes to the target's memory and
//! never calls into the target's own code; the one
//! exception is named: resolving a method address asks
//! the runtime for the method's compiled entry point
//! (Mono `mono_compile_method`, which JIT-compiles the
//! method if the runtime has not yet), and reading a
//! static field goes through the runtime's own accessor,
//! which can run the owning type's static constructor if
//! the runtime has not run it yet — the same property
//! Cheat Engine's collector has, stated here so no reader
//! mistakes the census for a passive memory read.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{Value, json};

mod il2cpp_backend;
mod mono_backend;

/// The protocol tag every frame exchange opens with; a
/// client speaking anything else is refused at handshake.
pub const PROTOCOL: &str = "fathom-mono-collector/1";

/// Environment variable carrying the seat socket path.
pub const SOCKET_ENV: &str = "FATHOM_MONO_COLLECTOR_SOCKET";

/// Environment variable naming the collector's
/// diagnostic log (appended lines: serve start, binds,
/// accepts, connection outcomes, symbol-resolution
/// routes). Off unless the seat sets it: the log exists
/// so a defect inside a foreign process can be
/// diagnosed from the collector's own state, where no
/// debugger can follow (a seat target under Yama scope
/// 1 refuses ptrace from anything but a parent).
pub const LOG_ENV: &str = "FATHOM_MONO_COLLECTOR_LOG";

/// Append one diagnostic line when [`LOG_ENV`] names a
/// file; a no-op otherwise, and never fails the caller.
fn diag(message: &str) {
    static LOG_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
    let path = LOG_PATH.get_or_init(|| std::env::var_os(LOG_ENV).map(PathBuf::from));
    let Some(path) = path else { return };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let line = format!(
        "[collector pid={} t={stamp}] {message}\n",
        std::process::id()
    );
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = file.write_all(line.as_bytes());
    }
}

/// Largest single frame either direction carries (64 MiB);
/// a peer asking for more is refused, never allocated.
pub const FRAME_BYTES_MAX: usize = 67_108_864;

/// Entries one enum op returns at most (the census keeps
/// counting and reports truncation past the cap).
pub const ENUM_ENTRIES_MAX: usize = 100_000;

/// Live instances one instances op returns at most.
pub const INSTANCES_MAX: usize = 4_096;

/// Objects the Mono static-root walk visits at most.
pub const WALK_NODES_MAX: usize = 250_000;

/// Depth the Mono static-root walk descends at most.
pub const WALK_DEPTH_MAX: usize = 64;

// ---------------------------------------------------------------------------
// Census shapes (shared by both backends; serialized verbatim)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct AssemblyEntry {
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ClassEntry {
    pub assembly: String,
    pub namespace: String,
    pub name: String,
    pub full_name: String,
    pub field_count: usize,
    pub method_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct FieldEntry {
    pub class: String,
    pub name: String,
    pub type_name: String,
    /// Byte offset from the object base for instance
    /// fields; the runtime's own value for statics
    /// (negative marks a thread-static slot in both
    /// runtimes' conventions).
    pub offset: i64,
    /// ECMA-335 field attributes (visibility, static,
    /// literal, initonly bits) as the runtime reports.
    pub flags: u32,
    pub is_static: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct MethodEntry {
    pub class: String,
    pub name: String,
    pub param_count: u32,
    pub return_type: String,
}

/// One enum subject's outcome: the entries, plus the
/// names of any classes whose own enumeration failed
/// and were skipped to keep the census alive. The
/// skipped names ride in the reply — reported, never
/// silently dropped (defect D2: one unresolvable class
/// name used to fail the whole fields/methods census).
pub struct EnumOutcome<T> {
    pub entries: Vec<T>,
    pub skipped: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct InstancesResult {
    /// How the instances were found: `liveness_from_statics`
    /// (IL2CPP) or `static_root_walk` (Mono) — the bound of
    /// the search is part of the answer.
    pub mechanism: &'static str,
    /// The search bound, stated in words: what was walked
    /// and what lies outside it.
    pub bound: &'static str,
    pub instances: Vec<u64>,
    pub truncated: bool,
    /// Objects visited on the way (Mono: nodes the
    /// walk visited; IL2CPP: static roots the census
    /// examined).
    pub visited: usize,
}

// ---------------------------------------------------------------------------
// Backend contract
// ---------------------------------------------------------------------------

pub struct Handshake {
    pub runtime: &'static str,
    pub detail: String,
}

pub trait Backend {
    /// Resolve the runtime's exports, attach this thread,
    /// and report the runtime identity. Called once.
    fn attach(&mut self) -> Result<Handshake, String>;
    fn assemblies(&mut self) -> Result<Vec<AssemblyEntry>, String>;
    fn classes(&mut self) -> Result<Vec<ClassEntry>, String>;
    fn fields(&mut self) -> Result<EnumOutcome<FieldEntry>, String>;
    fn methods(&mut self) -> Result<EnumOutcome<MethodEntry>, String>;
    fn instances(&mut self, class_full_name: &str) -> Result<InstancesResult, String>;
    fn resolve_field(&mut self, class: &str, field: &str) -> Result<Value, String>;
    fn resolve_method(&mut self, class: &str, method: &str) -> Result<Value, String>;
}

// ---------------------------------------------------------------------------
// dlsym resolution (the only symbol route; no link-time deps)
// ---------------------------------------------------------------------------

pub struct Symbols {
    resolved: BTreeMap<&'static str, usize>,
    /// Handles of the objects the loader has mapped in
    /// this process, collected lazily on the first
    /// global-scope miss: (object name as the loader
    /// reported it, `dlopen` handle). A Unity player
    /// loads `GameAssembly.so` RTLD_LOCAL, so its
    /// `il2cpp_*` exports never enter the global scope
    /// `RTLD_DEFAULT` searches; they resolve only
    /// through the object's own handle. An embedded
    /// Mono library loaded RTLD_LOCAL has the same
    /// property for its `mono_*` exports.
    handles: Option<Vec<(String, usize)>>,
}

impl Default for Symbols {
    fn default() -> Self {
        Self::new()
    }
}

impl Symbols {
    pub fn new() -> Self {
        Symbols {
            resolved: BTreeMap::new(),
            handles: None,
        }
    }

    /// Resolve one symbol by name or fail naming it.
    /// Routes, in order: the global scope (where a host
    /// exporting the runtime from its main program —
    /// the fixtures — is found), then the handle of
    /// every object the loader has mapped, the symbol's
    /// own runtime family first.
    pub fn get(&mut self, name: &'static str) -> Result<usize, String> {
        if let Some(addr) = self.resolved.get(name) {
            return Ok(*addr);
        }
        let cname = std::ffi::CString::new(name).expect("symbol names are static");
        // SAFETY: dlsym over the global scope; the returned
        // address is only ever transmuted to the documented
        // signature of the named public API by the caller.
        let mut addr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, cname.as_ptr()) };
        if addr.is_null() {
            addr = self.get_from_handles(name, &cname);
        }
        if addr.is_null() {
            return Err(format!(
                "runtime export '{name}' is not present in this process"
            ));
        }
        let addr = addr as usize;
        self.resolved.insert(name, addr);
        Ok(addr)
    }

    /// Resolve through per-object handles: the route a
    /// real Unity player needs, whose GameAssembly the
    /// loader mapped RTLD_LOCAL.
    fn get_from_handles(
        &mut self,
        name: &'static str,
        cname: &std::ffi::CString,
    ) -> *mut std::ffi::c_void {
        self.load_handles();
        let handles = self.handles.as_ref().expect("loaded above");
        // Family first, so the answer comes from the
        // runtime's own object when more than one object
        // carries the name; then every remaining handle.
        let family = |object: &str| -> bool {
            let base = object.rsplit('/').next().unwrap_or(object);
            if name.starts_with("il2cpp_") {
                base.contains("GameAssembly") || base.contains("il2cpp")
            } else if name.starts_with("mono_") {
                base.contains("mono") || base.contains("UnityPlayer")
            } else {
                false
            }
        };
        for wanted in [true, false] {
            for (object, handle) in handles {
                if family(object) != wanted {
                    continue;
                }
                // SAFETY: the handle came from
                // dlopen(RTLD_NOLOAD) over an object the
                // loader has mapped; dlsym on it searches
                // that object's own scope — exactly the
                // scope an RTLD_LOCAL load withholds from
                // the global one.
                let addr = unsafe { libc::dlsym(*handle as *mut std::ffi::c_void, cname.as_ptr()) };
                if !addr.is_null() {
                    diag(&format!("symbol {name} resolved via handle of {object}"));
                    return addr;
                }
            }
        }
        std::ptr::null_mut()
    }

    /// Collect a handle for every object the loader has
    /// mapped: `dl_iterate_phdr` names them, `dlopen`
    /// with RTLD_NOLOAD turns a name into a handle for
    /// what is already loaded (never a fresh load).
    fn load_handles(&mut self) {
        if self.handles.is_some() {
            return;
        }
        let mut names: Vec<String> = Vec::new();
        extern "C" fn collect(
            info: *mut libc::dl_phdr_info,
            _size: usize,
            data: *mut std::ffi::c_void,
        ) -> std::ffi::c_int {
            // SAFETY: `data` is the Vec<String> below,
            // alive for the whole synchronous walk;
            // `info` is the loader's own record.
            let names = unsafe { &mut *(data as *mut Vec<String>) };
            if !info.is_null() && !unsafe { (*info).dlpi_name }.is_null() {
                let name = unsafe { cstr((*info).dlpi_name) };
                if !name.is_empty() {
                    names.push(name);
                }
            }
            0
        }
        // SAFETY: the callback only appends loader-owned
        // names to the vector it is handed.
        unsafe {
            libc::dl_iterate_phdr(
                Some(collect),
                &mut names as *mut Vec<String> as *mut std::ffi::c_void,
            );
        }
        let mut handles = Vec::new();
        for name in names {
            let Ok(cname) = std::ffi::CString::new(name.as_str()) else {
                continue;
            };
            // SAFETY: RTLD_NOLOAD cannot load anything;
            // it only names an object already mapped.
            let handle = unsafe {
                libc::dlopen(
                    cname.as_ptr(),
                    libc::RTLD_NOW | libc::RTLD_NOLOAD | libc::RTLD_LOCAL,
                )
            };
            if !handle.is_null() {
                handles.push((name, handle as usize));
            }
        }
        diag(&format!("handle walk: {} loaded objects", handles.len()));
        self.handles = Some(handles);
    }

    /// Whether a symbol resolves at all (backend probing).
    pub fn present(&mut self, name: &'static str) -> bool {
        self.get(name).is_ok()
    }
}

/// Read a runtime-owned NUL-terminated string; never trusts
/// a null (returns the empty string) and caps the copy.
///
/// # Safety
/// `ptr` must be null or point at a NUL-terminated string
/// that stays valid for the duration of the call — the
/// runtime's own name accessors' outputs, which is all the
/// callers pass.
pub unsafe fn cstr(ptr: *const std::os::raw::c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: callers pass pointers returned by the
    // runtime's own name accessors, which are documented
    // NUL-terminated; the copy is bounded regardless.
    let mut len = 0usize;
    while len < 8192 && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
    String::from_utf8_lossy(bytes).into_owned()
}

/// `namespace.name`, or `name` when the namespace is empty.
pub fn full_name(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.to_string()
    } else {
        format!("{namespace}.{name}")
    }
}

/// Split a full class name into (namespace, name) at the
/// last dot; nested types (`Outer/Inner`) keep their
/// slash in the name half.
pub fn split_full_name(full: &str) -> (String, String) {
    match full.rfind('.') {
        Some(idx) => (full[..idx].to_string(), full[idx + 1..].to_string()),
        None => (String::new(), full.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Protocol server
// ---------------------------------------------------------------------------

static STARTED: AtomicBool = AtomicBool::new(false);

/// Library load entry (`.init_array`): spawns the server
/// thread when, and only when, the seat named a socket.
#[used]
#[unsafe(link_section = ".init_array")]
static INIT: extern "C" fn() = {
    extern "C" fn init() {
        if STARTED.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(socket) = std::env::var_os(SOCKET_ENV) else {
            return; // inert: no seat socket named
        };
        std::thread::spawn(move || serve(socket));
    }
    init
};

fn serve(socket: OsString) {
    let path = std::path::PathBuf::from(socket);
    diag(&format!("serve start: socket {}", path.display()));
    // One binder per socket path. The seat launches the
    // target with the collector preloaded and the socket
    // variable set; any second process that inherits
    // both (a child the target spawns with the same
    // environment) starts its own collector, and an
    // unconditional unlink + bind there would steal the
    // path: later connects would name that process's
    // listener — in a process hosting no runtime — while
    // this listener kept serving an unlinked inode. So:
    // a path whose socket already answers is owned and
    // this instance stands down; a path that does not
    // answer is stale and is taken over.
    if path.exists() {
        match UnixStream::connect(&path) {
            Ok(_) => {
                diag("socket already answers; another collector owns it — standing down");
                return;
            }
            Err(e) => {
                diag(&format!(
                    "existing socket does not answer ({e}); taking over the path"
                ));
            }
        }
    }
    let _ = std::fs::remove_file(&path);
    let listener = match UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(e) => {
            diag(&format!("bind failed: {e}"));
            return;
        }
    };
    diag("listening");
    let mut session: Option<Session> = None;
    let mut accepted: u64 = 0;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                accepted += 1;
                let n = accepted;
                diag(&format!("accept #{n}"));
                // A panic in one connection's handling
                // ends that connection, never the server:
                // the tools open a fresh connection per
                // call for the target's whole life, so the
                // accept loop must outlive every client.
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    serve_connection(&mut session, &mut stream)
                }));
                match outcome {
                    Ok(frames) => {
                        diag(&format!("connection #{n} closed after {frames} frame(s)"));
                    }
                    Err(_) => {
                        diag(&format!("connection #{n} panicked; server continues"));
                    }
                }
            }
            Err(e) => {
                diag(&format!("accept error: {e}"));
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// Serve one connection until the client closes it; a
/// malformed frame closes the connection, never the
/// server. Returns the frames served.
fn serve_connection(session: &mut Option<Session>, stream: &mut UnixStream) -> u64 {
    let mut frames: u64 = 0;
    while let Ok(Some(request)) = read_frame(stream) {
        let response = handle(session, &request);
        frames += 1;
        if write_frame(stream, &response).is_err() {
            break;
        }
    }
    frames
}

fn read_frame(stream: &mut UnixStream) -> std::io::Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > FRAME_BYTES_MAX {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame length out of bounds",
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    let value = serde_json::from_slice(&body)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(Some(value))
}

fn write_frame(stream: &mut UnixStream, value: &Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).expect("responses serialize");
    let len = u32::try_from(body.len()).expect("response under frame cap");
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

fn error(message: impl Into<String>) -> Value {
    json!({"ok": false, "error": message.into()})
}

/// An attached backend plus the handshake it reported.
struct Session {
    backend: Box<dyn Backend>,
    handshake: Handshake,
}

/// Attach (once) and return the live session. Detection:
/// whichever runtime answers its domain getter — IL2CPP
/// first, because a Mono-hosted Unity player also maps
/// Mono-derived libraries in some configurations, while
/// an IL2CPP player never hosts a Mono domain.
fn attach(session: &mut Option<Session>) -> Result<&mut Session, String> {
    if session.is_none() {
        let mut candidate: Box<dyn Backend> = Box::new(il2cpp_backend::Il2Cpp::new());
        match candidate.attach() {
            Ok(handshake) => {
                *session = Some(Session {
                    backend: candidate,
                    handshake,
                })
            }
            Err(il2cpp_err) => {
                let mut candidate: Box<dyn Backend> = Box::new(mono_backend::Mono::new());
                match candidate.attach() {
                    Ok(handshake) => {
                        *session = Some(Session {
                            backend: candidate,
                            handshake,
                        })
                    }
                    Err(mono_err) => {
                        return Err(format!(
                            "no managed runtime answered: il2cpp ({il2cpp_err}); mono ({mono_err})"
                        ));
                    }
                }
            }
        }
    }
    Ok(session.as_mut().expect("attached above"))
}

/// The handshake facts: the stored runtime identity plus
/// a live assembly count, so the answer stays current.
fn handshake(session: &mut Option<Session>) -> Result<Value, String> {
    let session = attach(session)?;
    let assemblies = session.backend.assemblies()?;
    Ok(json!({
        "protocol": PROTOCOL,
        "runtime": session.handshake.runtime,
        "detail": session.handshake.detail,
        "assemblies": assemblies.len(),
    }))
}

fn handle(session: &mut Option<Session>, request: &Value) -> Value {
    let op = request.get("op").and_then(Value::as_str).unwrap_or("");
    let result: Result<Value, String> = (|| match op {
        "handshake" => handshake(session),
        "enum" => {
            let session = attach(session)?;
            let what = request.get("what").and_then(Value::as_str).unwrap_or("");
            let filter = request.get("filter").and_then(Value::as_str);
            enum_op(session.backend.as_mut(), what, filter)
        }
        "instances" => {
            let session = attach(session)?;
            let class = request
                .get("class")
                .and_then(Value::as_str)
                .ok_or("instances requires a 'class'")?;
            let found = session.backend.instances(class)?;
            Ok(json!({
                "class": class,
                "mechanism": found.mechanism,
                "bound": found.bound,
                "instances": found.instances.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>(),
                "count": found.instances.len(),
                "truncated": found.truncated,
                "visited": found.visited,
            }))
        }
        "resolve" => {
            let session = attach(session)?;
            let class = request
                .get("class")
                .and_then(Value::as_str)
                .ok_or("resolve requires a 'class'")?;
            match (
                request.get("field").and_then(Value::as_str),
                request.get("method").and_then(Value::as_str),
            ) {
                (Some(field), None) => session.backend.resolve_field(class, field),
                (None, Some(method)) => session.backend.resolve_method(class, method),
                _ => Err("resolve requires exactly one of 'field' or 'method'".to_string()),
            }
        }
        other => Err(format!("unknown op '{other}'")),
    })();
    match result {
        Ok(mut value) => {
            value
                .as_object_mut()
                .expect("responses are objects")
                .insert("ok".to_string(), Value::Bool(true));
            value
        }
        Err(message) => error(message),
    }
}

/// One enum op: collect from the backend, apply the
/// substring filter over the entry's searchable text,
/// cap, and report totals honestly.
fn enum_op(backend: &mut dyn Backend, what: &str, filter: Option<&str>) -> Result<Value, String> {
    let matches = |text: &str| filter.is_none_or(|needle| text.contains(needle));
    let (entries, total, skipped): (Vec<Value>, usize, Vec<String>) = match what {
        "assemblies" => {
            let all = backend.assemblies()?;
            let total = all.len();
            (
                all.into_iter()
                    .filter(|e| matches(&e.name))
                    .map(|e| serde_json::to_value(e).expect("entry serializes"))
                    .collect(),
                total,
                Vec::new(),
            )
        }
        "classes" => {
            let all = backend.classes()?;
            let total = all.len();
            (
                all.into_iter()
                    .filter(|e| matches(&format!("{} {}", e.full_name, e.assembly)))
                    .map(|e| serde_json::to_value(e).expect("entry serializes"))
                    .collect(),
                total,
                Vec::new(),
            )
        }
        "fields" => {
            let outcome = backend.fields()?;
            let total = outcome.entries.len();
            (
                outcome
                    .entries
                    .into_iter()
                    .filter(|e| matches(&format!("{}.{}", e.class, e.name)))
                    .map(|e| serde_json::to_value(e).expect("entry serializes"))
                    .collect(),
                total,
                outcome.skipped,
            )
        }
        "methods" => {
            let outcome = backend.methods()?;
            let total = outcome.entries.len();
            (
                outcome
                    .entries
                    .into_iter()
                    .filter(|e| matches(&format!("{}.{}", e.class, e.name)))
                    .map(|e| serde_json::to_value(e).expect("entry serializes"))
                    .collect(),
                total,
                outcome.skipped,
            )
        }
        other => return Err(format!("unknown enum subject '{other}'")),
    };
    let truncated = entries.len() > ENUM_ENTRIES_MAX;
    let entries: Vec<Value> = entries.into_iter().take(ENUM_ENTRIES_MAX).collect();
    Ok(json!({
        "what": what,
        "entries": entries,
        "total": total,
        "returned": entries.len(),
        "truncated": truncated,
        "skipped": skipped,
    }))
}
