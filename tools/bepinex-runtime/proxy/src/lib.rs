//! Estate Doorstop-class proxy (`winhttp.dll`) — clean-room implementation
//! of the bootstrap contract specified in SPEC.md S1 (Mono) and S10.1
//! (IL2CPP/CoreCLR dialect), written from the design only.
//!
//! Mechanism:
//!   1. The game process loads this DLL in place of the system `winhttp`
//!      (search-order proxying). Every export of the real library is a
//!      naked trampoline that tail-jumps through a pointer slot; slots are
//!      filled from the genuine system library at attach time, so the
//!      forwarded surface is byte-for-byte the host's own behaviour.
//!   2. At attach, `doorstop_config.ini` beside the proxy is parsed. When
//!      enabled, a worker path is armed:
//!        - Mono titles: the Mono embedding exports `mono_jit_init` /
//!          `mono_jit_init_version` are detoured (12-byte absolute jump,
//!          trampoline preserves the original). Inside the detour, once
//!          the runtime has created its root domain, the target
//!          assembly's `Doorstop.Entrypoint.Start()` is invoked on the
//!          game's own thread — before Unity loads game assemblies.
//!          A polling fallback covers runtimes whose init exports are
//!          not patchable.
//!        - IL2CPP dialect (`[Il2Cpp] coreclr_path` present): the bundled
//!          CoreCLR is hosted via `coreclr_initialize` and the same
//!          entrypoint contract is invoked through a delegate.
//!   3. All proxy-side diagnostics go to `estate-doorstop.log` beside the
//!      proxy. Nothing is written anywhere else.
//!
//! Bounds: fixed-size buffers only, no allocation beyond Win32-owned
//! strings, every failure is logged and leaves the game unmodified
//! (the proxy never blocks process startup).

#![allow(non_snake_case)]
// The proxy is a single FFI boundary: nearly every function here calls
// Win32/Mono C APIs. unsafe_op_in_unsafe_fn is allowed crate-wide so the
// unsafe fn signatures themselves carry the contract; per-call-site
// blocks would add noise without adding information.
#![allow(unsafe_op_in_unsafe_fn)]

use core::ffi::{c_char, c_void};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

// ---------------------------------------------------------------- Win32 FFI

type Hmodule = *mut c_void;
type Farproc = *mut c_void;

const DLL_PROCESS_ATTACH: u32 = 1;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_APPEND_DATA: u32 = 0x0004;
const OPEN_ALWAYS: u32 = 4;
const FILE_SHARE_READ: u32 = 0x1;
const INVALID_HANDLE: isize = -1;

unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> Hmodule;
    fn GetProcAddress(module: Hmodule, name: *const c_char) -> Farproc;
    fn GetModuleHandleW(name: *const u16) -> Hmodule;
    fn GetModuleFileNameW(module: Hmodule, buf: *mut u16, size: u32) -> u32;
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: u32) -> u32;
    fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> i32;
    fn CreateThread(
        attrs: *mut c_void,
        stack: usize,
        start: unsafe extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        tid: *mut u32,
    ) -> *mut c_void;
    fn Sleep(ms: u32);
    fn VirtualAlloc(addr: *mut c_void, size: usize, ty: u32, protect: u32) -> *mut c_void;
    fn VirtualProtect(addr: *mut c_void, size: usize, new: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(proc: *mut c_void, addr: *const c_void, size: usize) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        attrs: *mut c_void,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> isize;
    fn WriteFile(handle: isize, buf: *const u8, len: u32, written: *mut u32, overlapped: *mut c_void) -> i32;
    fn CloseHandle(handle: isize) -> i32;
    fn WideCharToMultiByte(
        codepage: u32,
        flags: u32,
        wide: *const u16,
        wide_len: i32,
        multi: *mut c_char,
        multi_len: i32,
        default: *const c_char,
        used: *mut i32,
    ) -> i32;
    fn DisableThreadLibraryCalls(module: Hmodule) -> i32;
}

// ------------------------------------------------------- forwarded exports
//
// One slot per export of the censused proxy surface (82 names: the WinHTTP
// family plus the version-info family the same proxy binary carries).
// Slots start at `fallback_zero`; DllMain re-points them at the genuine
// system library. A trampoline is a naked tail-jump through its slot, so
// argument registers and the stack reach the real function untouched.

unsafe extern "C" fn fallback_zero() -> usize {
    0
}

macro_rules! fwd {
    ($name:ident, $slot:ident) => {
        static $slot: AtomicUsize = AtomicUsize::new(0);
        #[unsafe(naked)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name() {
            core::arch::naked_asm!(
                "jmp qword ptr [rip + {slot}]",
                slot = sym $slot,
            );
        }
    };
}

fwd!(GetFileVersionInfoA, S00);
fwd!(GetFileVersionInfoByHandle, S01);
fwd!(GetFileVersionInfoExA, S02);
fwd!(GetFileVersionInfoExW, S03);
fwd!(GetFileVersionInfoSizeA, S04);
fwd!(GetFileVersionInfoSizeExA, S05);
fwd!(GetFileVersionInfoSizeExW, S06);
fwd!(GetFileVersionInfoSizeW, S07);
fwd!(GetFileVersionInfoW, S08);
fwd!(Private1, S09);
fwd!(SvchostPushServiceGlobals, S10);
fwd!(VerFindFileA, S11);
fwd!(VerFindFileW, S12);
fwd!(VerInstallFileA, S13);
fwd!(VerInstallFileW, S14);
fwd!(VerLanguageNameA, S15);
fwd!(VerLanguageNameW, S16);
fwd!(VerQueryValueA, S17);
fwd!(VerQueryValueW, S18);
fwd!(WinHttpAddRequestHeaders, S19);
fwd!(WinHttpAutoProxySvcMain, S20);
fwd!(WinHttpCheckPlatform, S21);
fwd!(WinHttpCloseHandle, S22);
fwd!(WinHttpConnect, S23);
fwd!(WinHttpConnectionDeletePolicyEntries, S24);
fwd!(WinHttpConnectionDeleteProxyInfo, S25);
fwd!(WinHttpConnectionFreeNameList, S26);
fwd!(WinHttpConnectionFreeProxyInfo, S27);
fwd!(WinHttpConnectionFreeProxyList, S28);
fwd!(WinHttpConnectionGetNameList, S29);
fwd!(WinHttpConnectionGetProxyInfo, S30);
fwd!(WinHttpConnectionGetProxyList, S31);
fwd!(WinHttpConnectionSetPolicyEntries, S32);
fwd!(WinHttpConnectionSetProxyInfo, S33);
fwd!(WinHttpConnectionUpdateIfIndexTable, S34);
fwd!(WinHttpCrackUrl, S35);
fwd!(WinHttpCreateProxyResolver, S36);
fwd!(WinHttpCreateUrl, S37);
fwd!(WinHttpDetectAutoProxyConfigUrl, S38);
fwd!(WinHttpFreeProxyResult, S39);
fwd!(WinHttpFreeProxyResultEx, S40);
fwd!(WinHttpFreeProxySettings, S41);
fwd!(WinHttpGetDefaultProxyConfiguration, S42);
fwd!(WinHttpGetIEProxyConfigForCurrentUser, S43);
fwd!(WinHttpGetProxyForUrl, S44);
fwd!(WinHttpGetProxyForUrlEx, S45);
fwd!(WinHttpGetProxyForUrlEx2, S46);
fwd!(WinHttpGetProxyForUrlHvsi, S47);
fwd!(WinHttpGetProxyResult, S48);
fwd!(WinHttpGetProxyResultEx, S49);
fwd!(WinHttpGetProxySettingsVersion, S50);
fwd!(WinHttpGetTunnelSocket, S51);
fwd!(WinHttpOpen, S52);
fwd!(WinHttpOpenRequest, S53);
fwd!(WinHttpPacJsWorkerMain, S54);
fwd!(WinHttpProbeConnectivity, S55);
fwd!(WinHttpQueryAuthSchemes, S56);
fwd!(WinHttpQueryDataAvailable, S57);
fwd!(WinHttpQueryHeaders, S58);
fwd!(WinHttpQueryOption, S59);
fwd!(WinHttpReadData, S60);
fwd!(WinHttpReadProxySettings, S61);
fwd!(WinHttpReadProxySettingsHvsi, S62);
fwd!(WinHttpReceiveResponse, S63);
fwd!(WinHttpResetAutoProxy, S64);
fwd!(WinHttpSaveProxyCredentials, S65);
fwd!(WinHttpSendRequest, S66);
fwd!(WinHttpSetCredentials, S67);
fwd!(WinHttpSetDefaultProxyConfiguration, S68);
fwd!(WinHttpSetOption, S69);
fwd!(WinHttpSetStatusCallback, S70);
fwd!(WinHttpSetTimeouts, S71);
fwd!(WinHttpTimeFromSystemTime, S72);
fwd!(WinHttpTimeToSystemTime, S73);
fwd!(WinHttpWebSocketClose, S74);
fwd!(WinHttpWebSocketCompleteUpgrade, S75);
fwd!(WinHttpWebSocketQueryCloseStatus, S76);
fwd!(WinHttpWebSocketReceive, S77);
fwd!(WinHttpWebSocketSend, S78);
fwd!(WinHttpWebSocketShutdown, S79);
fwd!(WinHttpWriteData, S80);
fwd!(WinHttpWriteProxySettings, S81);

/// (export name, slot) pairs, in the censused ordinal order.
static EXPORTS: &[(&str, &AtomicUsize)] = &[
    ("GetFileVersionInfoA", &S00),
    ("GetFileVersionInfoByHandle", &S01),
    ("GetFileVersionInfoExA", &S02),
    ("GetFileVersionInfoExW", &S03),
    ("GetFileVersionInfoSizeA", &S04),
    ("GetFileVersionInfoSizeExA", &S05),
    ("GetFileVersionInfoSizeExW", &S06),
    ("GetFileVersionInfoSizeW", &S07),
    ("GetFileVersionInfoW", &S08),
    ("Private1", &S09),
    ("SvchostPushServiceGlobals", &S10),
    ("VerFindFileA", &S11),
    ("VerFindFileW", &S12),
    ("VerInstallFileA", &S13),
    ("VerInstallFileW", &S14),
    ("VerLanguageNameA", &S15),
    ("VerLanguageNameW", &S16),
    ("VerQueryValueA", &S17),
    ("VerQueryValueW", &S18),
    ("WinHttpAddRequestHeaders", &S19),
    ("WinHttpAutoProxySvcMain", &S20),
    ("WinHttpCheckPlatform", &S21),
    ("WinHttpCloseHandle", &S22),
    ("WinHttpConnect", &S23),
    ("WinHttpConnectionDeletePolicyEntries", &S24),
    ("WinHttpConnectionDeleteProxyInfo", &S25),
    ("WinHttpConnectionFreeNameList", &S26),
    ("WinHttpConnectionFreeProxyInfo", &S27),
    ("WinHttpConnectionFreeProxyList", &S28),
    ("WinHttpConnectionGetNameList", &S29),
    ("WinHttpConnectionGetProxyInfo", &S30),
    ("WinHttpConnectionGetProxyList", &S31),
    ("WinHttpConnectionSetPolicyEntries", &S32),
    ("WinHttpConnectionSetProxyInfo", &S33),
    ("WinHttpConnectionUpdateIfIndexTable", &S34),
    ("WinHttpCrackUrl", &S35),
    ("WinHttpCreateProxyResolver", &S36),
    ("WinHttpCreateUrl", &S37),
    ("WinHttpDetectAutoProxyConfigUrl", &S38),
    ("WinHttpFreeProxyResult", &S39),
    ("WinHttpFreeProxyResultEx", &S40),
    ("WinHttpFreeProxySettings", &S41),
    ("WinHttpGetDefaultProxyConfiguration", &S42),
    ("WinHttpGetIEProxyConfigForCurrentUser", &S43),
    ("WinHttpGetProxyForUrl", &S44),
    ("WinHttpGetProxyForUrlEx", &S45),
    ("WinHttpGetProxyForUrlEx2", &S46),
    ("WinHttpGetProxyForUrlHvsi", &S47),
    ("WinHttpGetProxyResult", &S48),
    ("WinHttpGetProxyResultEx", &S49),
    ("WinHttpGetProxySettingsVersion", &S50),
    ("WinHttpGetTunnelSocket", &S51),
    ("WinHttpOpen", &S52),
    ("WinHttpOpenRequest", &S53),
    ("WinHttpPacJsWorkerMain", &S54),
    ("WinHttpProbeConnectivity", &S55),
    ("WinHttpQueryAuthSchemes", &S56),
    ("WinHttpQueryDataAvailable", &S57),
    ("WinHttpQueryHeaders", &S58),
    ("WinHttpQueryOption", &S59),
    ("WinHttpReadData", &S60),
    ("WinHttpReadProxySettings", &S61),
    ("WinHttpReadProxySettingsHvsi", &S62),
    ("WinHttpReceiveResponse", &S63),
    ("WinHttpResetAutoProxy", &S64),
    ("WinHttpSaveProxyCredentials", &S65),
    ("WinHttpSendRequest", &S66),
    ("WinHttpSetCredentials", &S67),
    ("WinHttpSetDefaultProxyConfiguration", &S68),
    ("WinHttpSetOption", &S69),
    ("WinHttpSetStatusCallback", &S70),
    ("WinHttpSetTimeouts", &S71),
    ("WinHttpTimeFromSystemTime", &S72),
    ("WinHttpTimeToSystemTime", &S73),
    ("WinHttpWebSocketClose", &S74),
    ("WinHttpWebSocketCompleteUpgrade", &S75),
    ("WinHttpWebSocketQueryCloseStatus", &S76),
    ("WinHttpWebSocketReceive", &S77),
    ("WinHttpWebSocketSend", &S78),
    ("WinHttpWebSocketShutdown", &S79),
    ("WinHttpWriteData", &S80),
    ("WinHttpWriteProxySettings", &S81),
];

// ------------------------------------------------------------------ helpers

const MAX_PATH_W: usize = 1024;

fn wide(s: &str) -> [u16; MAX_PATH_W] {
    let mut out = [0u16; MAX_PATH_W];
    for (i, u) in s.encode_utf16().take(MAX_PATH_W - 1).enumerate() {
        out[i] = u;
    }
    out
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Directory (with trailing backslash) of the module at `module`.
fn module_dir(module: Hmodule) -> String {
    let mut buf = [0u16; MAX_PATH_W];
    let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), MAX_PATH_W as u32) };
    if n == 0 {
        return String::new();
    }
    let path = wide_to_string(&buf);
    match path.rfind('\\') {
        Some(i) => path[..=i].to_string(),
        None => path,
    }
}

fn process_path() -> String {
    let mut buf = [0u16; MAX_PATH_W];
    let n = unsafe { GetModuleFileNameW(core::ptr::null_mut(), buf.as_mut_ptr(), MAX_PATH_W as u32) };
    if n == 0 {
        return String::new();
    }
    wide_to_string(&buf)
}

fn set_env(name: &str, value: &str) {
    let n = wide(name);
    let v = wide(value);
    unsafe {
        SetEnvironmentVariableW(n.as_ptr(), v.as_ptr());
    }
}

fn env_present(name: &str) -> bool {
    let n = wide(name);
    let mut buf = [0u16; 8];
    let r = unsafe { GetEnvironmentVariableW(n.as_ptr(), buf.as_mut_ptr(), 8) };
    r != 0
}

/// Append one line to `estate-doorstop.log` in the game root. Best effort:
/// logging never fails the bootstrap.
fn plog(root: &str, msg: &str) {
    let path = format!("{root}estate-doorstop.log");
    let w = wide(&path);
    // Append-only access: FILE_APPEND_DATA alone. GENERIC_WRITE also
    // grants FILE_WRITE_DATA, which cancels the append semantics —
    // every open then writes from offset 0 and lines overwrite each
    // other (found in-game 2026-12-20: the log held only line tails).
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_APPEND_DATA,
            FILE_SHARE_READ,
            core::ptr::null_mut(),
            OPEN_ALWAYS,
            0,
            core::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE {
        return;
    }
    let line = format!("[estate-doorstop] {msg}\r\n");
    let mut written = 0u32;
    unsafe {
        WriteFile(h, line.as_ptr(), line.len() as u32, &mut written, core::ptr::null_mut());
        CloseHandle(h);
    }
}

// ------------------------------------------------------------------- config

#[derive(Default)]
struct Config {
    enabled: bool,
    ignore_disable_switch: bool,
    target_assembly: String,
    dll_search_path_override: String,
    il2cpp_coreclr_path: String,
    il2cpp_corlib_dir: String,
}

/// Minimal reader for the doorstop INI dialect (SPEC S1/S10.1): sections,
/// `key = value`, `;`/`#` comments. Unknown keys are ignored by design.
fn load_config(root: &str) -> Config {
    let mut cfg = Config::default();
    let path = format!("{root}doorstop_config.ini");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => return cfg,
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some(eq) = line.find('=') else { continue };
        let key = line[..eq].trim().to_ascii_lowercase();
        let value = line[eq + 1..].trim().to_string();
        let truthy = matches!(value.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
        match (section.as_str(), key.as_str()) {
            ("general", "enabled") => cfg.enabled = truthy,
            ("general", "ignore_disable_switch") => cfg.ignore_disable_switch = truthy,
            ("general", "target_assembly") => cfg.target_assembly = value,
            ("unitymono", "dll_search_path_override") => cfg.dll_search_path_override = value,
            ("il2cpp", "coreclr_path") => cfg.il2cpp_coreclr_path = value,
            ("il2cpp", "corlib_dir") => cfg.il2cpp_corlib_dir = value,
            _ => {}
        }
    }
    cfg
}

// -------------------------------------------------------------- mono bridge

type MonoDomain = *mut c_void;
type MonoJitInit = unsafe extern "C" fn(*const c_char, *const c_char) -> MonoDomain;
type MonoDomainGet = unsafe extern "C" fn() -> MonoDomain;
type MonoThreadAttach = unsafe extern "C" fn(MonoDomain) -> *mut c_void;
type MonoAssemblyOpen = unsafe extern "C" fn(MonoDomain, *const c_char) -> *mut c_void;
type MonoAssemblyImage = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type MonoClassFromName =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *mut c_void;
type MonoMethodFromName =
    unsafe extern "C" fn(*mut c_void, *const c_char, i32) -> *mut c_void;
type MonoRuntimeInvoke = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut *mut c_void,
    *mut *mut c_void,
) -> *mut c_void;
type MonoSetAssembliesPath = unsafe extern "C" fn(*const c_char);

struct MonoApi {
    domain_get: MonoDomainGet,
    thread_attach: Option<MonoThreadAttach>,
    assembly_open: MonoAssemblyOpen,
    assembly_image: MonoAssemblyImage,
    class_from_name: MonoClassFromName,
    method_from_name: MonoMethodFromName,
    runtime_invoke: MonoRuntimeInvoke,
    set_assemblies_path: Option<MonoSetAssembliesPath>,
}

static MONO: AtomicUsize = AtomicUsize::new(0); // *mut MonoApi, set once
static INVOKED: AtomicBool = AtomicBool::new(false);
static ROOT: AtomicUsize = AtomicUsize::new(0); // leaked String: game root
static TARGET: AtomicUsize = AtomicUsize::new(0); // leaked String: target assembly full path
static SEARCH_OVERRIDE: AtomicUsize = AtomicUsize::new(0); // leaked String or 0

fn leak_string(s: String) -> *const String {
    Box::into_raw(Box::new(s))
}

fn get_string(slot: &AtomicUsize) -> &str {
    let p = slot.load(Ordering::SeqCst) as *const String;
    if p.is_null() {
        ""
    } else {
        unsafe { &*p }
    }
}

fn root() -> &'static str {
    get_string(&ROOT)
}

unsafe fn resolve<T>(module: Hmodule, name: &str) -> Option<T> {
    let mut cname = [0u8; 64];
    let bytes = name.as_bytes();
    if bytes.len() >= 64 {
        return None;
    }
    cname[..bytes.len()].copy_from_slice(bytes);
    let p = GetProcAddress(module, cname.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(core::mem::transmute_copy(&p))
    }
}

fn mono_module() -> Hmodule {
    for name in ["mono-2.0-bdwgc.dll", "mono-2.0-sgen.dll", "mono.dll"] {
        let w = wide(name);
        let m = unsafe { GetModuleHandleW(w.as_ptr()) };
        if !m.is_null() {
            return m;
        }
    }
    core::ptr::null_mut()
}

/// The invoke step shared by the hook path and the polling fallback.
/// Runs the SPEC S1 sequence: env vars, thread attach, assembly open,
/// `Doorstop.Entrypoint.Start()` via `mono_runtime_invoke`.
fn invoke_entrypoint(domain: MonoDomain) {
    if INVOKED.swap(true, Ordering::SeqCst) {
        return;
    }
    let root = root();
    let api_ptr = MONO.load(Ordering::SeqCst) as *const MonoApi;
    if api_ptr.is_null() || domain.is_null() {
        plog(root, "invoke skipped: no mono api or null domain");
        return;
    }
    let api = unsafe { &*api_ptr };
    unsafe {
        if let Some(attach) = api.thread_attach {
            let _ = attach(domain);
        }
        // SPEC S1 environment contract.
        let exe = process_path();
        set_env("DOORSTOP_PROCESS_PATH", &exe);
        let target = get_string(&TARGET).to_string();
        set_env("DOORSTOP_INVOKE_DLL_PATH", &target);
        // <exe dir><ExeName>_Data\Managed
        let exe_dir = module_dir(core::ptr::null_mut());
        let exe_name = exe.rsplit('\\').next().unwrap_or("").replace(".exe", "");
        let managed = format!("{exe_dir}{exe_name}_Data\\Managed");
        set_env("DOORSTOP_MANAGED_FOLDER_DIR", &managed);
        let core_dir = target
            .rsplit('\\')
            .nth(1)
            .map(|_| target[..target.rfind('\\').unwrap_or(0) + 1].to_string())
            .unwrap_or_default();
        set_env("DOORSTOP_DLL_SEARCH_DIRS", &core_dir);

        let mut cpath = [0u8; 1024];
        let tb = target.as_bytes();
        if tb.len() >= 1024 {
            plog(root, "invoke failed: target path too long");
            return;
        }
        cpath[..tb.len()].copy_from_slice(tb);
        let assembly = (api.assembly_open)(domain, cpath.as_ptr() as *const c_char);
        if assembly.is_null() {
            plog(root, "invoke failed: mono_domain_assembly_open returned null");
            return;
        }
        let image = (api.assembly_image)(assembly);
        let ns = b"Doorstop\0";
        let tn = b"Entrypoint\0";
        let klass = (api.class_from_name)(
            image,
            ns.as_ptr() as *const c_char,
            tn.as_ptr() as *const c_char,
        );
        if klass.is_null() {
            plog(root, "invoke failed: Doorstop.Entrypoint class not found");
            return;
        }
        let mn = b"Start\0";
        let method = (api.method_from_name)(klass, mn.as_ptr() as *const c_char, 0);
        if method.is_null() {
            plog(root, "invoke failed: Entrypoint.Start method not found");
            return;
        }
        let mut exc: *mut c_void = core::ptr::null_mut();
        let _ = (api.runtime_invoke)(method, core::ptr::null_mut(), core::ptr::null_mut(), &mut exc);
        if !exc.is_null() {
            plog(root, "invoke completed WITH MANAGED EXCEPTION (see preloader log)");
        } else {
            plog(root, "invoke ok: Doorstop.Entrypoint.Start() returned");
        }
    }
}

// --- native detour of mono_jit_init{,_version} ---------------------------
//
// 12-byte absolute jump: 48 B8 <imm64> FF E0 (mov rax, addr; jmp rax).
// The trampoline replays the overwritten prologue and jumps back, so
// the original function is callable with its exact original semantics.
//
// Two hard lessons from the first seat run (Unity 2020.3.45,
// mono-2.0-bdwgc) are designed in here:
//  1. The exports are THUNKS: mono_jit_init is `xor edx,edx; jmp rel32`
//     and mono_jit_init_version is a bare `jmp rel32` into the shared
//     implementation. Replaying a stolen rel32 jump from a trampoline
//     at a different address jumps into the wild (the first run died
//     with an execute page fault at a heap address). So the detour
//     FOLLOWS leading jumps to the real implementation and hooks that.
//  2. The stolen length must cover whole instructions (>= the 12-byte
//     patch). A bounded prologue walker sizes the instructions it
//     knows; anything else — control flow, RIP-relative operands, an
//     unknown opcode — REFUSES the hook and leaves the polling
//     fallback to do the job. A refused hook is a safe outcome; a
//     corrupt trampoline is not.

const JMP_SIZE: usize = 12;

/// Follow a leading `jmp rel32` (E9), optionally preceded by the
/// 2-byte `xor edx,edx` (33 D2) the mono_jit_init thunk uses to pass a
/// null version. Bounded hops; returns the final address.
unsafe fn follow_jumps(mut addr: usize) -> usize {
    for _ in 0..8 {
        let p = addr as *const u8;
        if *p == 0xE9 {
            let rel = i32::from_le_bytes([*p.add(1), *p.add(2), *p.add(3), *p.add(4)]);
            addr = (addr as isize + 5 + rel as isize) as usize;
            continue;
        }
        if *p == 0x33 && *p.add(1) == 0xD2 && *p.add(2) == 0xE9 {
            let rel = i32::from_le_bytes([*p.add(3), *p.add(4), *p.add(5), *p.add(6)]);
            addr = (addr as isize + 7 + rel as isize) as usize;
            continue;
        }
        break;
    }
    addr
}

/// Length of the ModRM (+SIB + displacement) encoding starting at `p`
/// (which points at the ModRM byte), or None for a RIP-relative form
/// (mod=00, rm=101 without SIB) — position-dependent, not copyable.
unsafe fn modrm_len(p: *const u8) -> Option<usize> {
    let m = *p;
    let mode = m >> 6;
    let rm = m & 7;
    if mode == 3 {
        return Some(1);
    }
    let mut len = 1usize;
    let mut disp = 0usize;
    if rm == 4 {
        // SIB byte follows
        let sib = *p.add(1);
        len += 1;
        let base = sib & 7;
        if mode == 0 && base == 5 {
            disp = 4; // absolute disp32 via SIB base=101: position-independent
        }
    } else if mode == 0 && rm == 5 {
        return None; // RIP-relative disp32
    }
    disp += match mode {
        0 => 0,
        1 => 1,
        _ => 4,
    };
    Some(len + disp)
}

/// Size of one instruction at `p` for the prologue forms a compiler
/// emits at a function head, or None when the form is not provably
/// copyable (control flow, escapes, anything unlisted).
unsafe fn insn_len(p: *const u8) -> Option<usize> {
    let mut i = 0usize;
    let mut rex_w = false;
    let b0 = *p;
    if (0x40..=0x4F).contains(&b0) {
        rex_w = b0 & 0x8 != 0;
        i += 1;
    }
    let op = *p.add(i);
    let extra: usize = match op {
        // ModRM, no immediate
        0x89 | 0x8B | 0x8D | 0x63 | 0x31 | 0x33 | 0x3B | 0x85 | 0x39 | 0x2B | 0x03 | 0x23
        | 0xFF => {
            // 0xFF is the inc/dec/call group: only the register-direct
            // and memory forms without control transfer are accepted by
            // the caller's byte check below.
            modrm_len(p.add(i + 1))? + 1
        }
        0x81 => modrm_len(p.add(i + 1))? + 1 + 4,
        0x83 => modrm_len(p.add(i + 1))? + 1 + 1,
        0xC7 => modrm_len(p.add(i + 1))? + 1 + 4,
        0xC6 => modrm_len(p.add(i + 1))? + 1 + 1,
        0x50..=0x5F => 1,          // push/pop register
        0x90 => 1,                 // nop
        0x68 => 1 + 4,             // push imm32
        0x6A => 1 + 1,             // push imm8
        0xB8..=0xBF => 1 + if rex_w { 8 } else { 4 }, // mov r, imm
        _ => return None,
    };
    // 0xFF /2 (call) and /4 (jmp) are control transfers: refuse even
    // though their length is computable.
    if op == 0xFF {
        let reg = (*p.add(i + 1) >> 3) & 7;
        if reg == 2 || reg == 4 {
            return None;
        }
    }
    Some(i + extra)
}

/// Number of prologue bytes to steal at `target` so the copy covers
/// whole instructions and at least the 12-byte patch, or None when the
/// prologue is not provably copyable.
unsafe fn prologue_steal(target: usize) -> Option<usize> {
    let mut total = 0usize;
    while total < JMP_SIZE {
        let n = insn_len((target + total) as *const u8)?;
        if n == 0 || total + n > 32 {
            return None;
        }
        total += n;
    }
    Some(total)
}

static TRAMP_INIT_VERSION: AtomicUsize = AtomicUsize::new(0);
static TRAMP_INIT: AtomicUsize = AtomicUsize::new(0);
static TRAMP_ASM_OPEN: AtomicUsize = AtomicUsize::new(0);

/// Post-init invoke point. When the mono_jit_init detour loses the
/// module-load race (the game calls jit_init before the worker arms
/// the hook), the entrypoint still has to run before game assemblies
/// load — and it must run on the game's own thread with the runtime
/// fully initialized (invoking from the worker thread against a
/// just-created domain crashes inside Mono: seat gate run 11,
/// object.c `klass' assertion). The first mono_domain_assembly_open
/// for a game assembly is exactly that point: init is complete, the
/// caller is the game's loader thread, and no game assembly has been
/// returned yet. invoke_entrypoint claims INVOKED before it opens the
/// preloader assembly, so the recursion through this hook passes
/// straight through to the original.
unsafe extern "C" fn hook_assembly_open(domain: MonoDomain, name: *const c_char) -> *mut c_void {
    if !domain.is_null() && !INVOKED.load(Ordering::SeqCst) {
        invoke_entrypoint(domain);
    }
    let tramp = TRAMP_ASM_OPEN.load(Ordering::SeqCst);
    let orig: MonoAssemblyOpen = core::mem::transmute(tramp);
    orig(domain, name)
}

unsafe fn make_trampoline(target: usize, steal: usize) -> usize {
    let buf = VirtualAlloc(
        core::ptr::null_mut(),
        64,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE,
    ) as *mut u8;
    if buf.is_null() {
        return 0;
    }
    // copy the stolen prologue (whole instructions, >= the patch size)
    core::ptr::copy_nonoverlapping(target as *const u8, buf, steal);
    // mov rax, target+steal ; jmp rax
    let tail = buf.add(steal);
    *tail = 0x48;
    *tail.add(1) = 0xB8;
    core::ptr::copy_nonoverlapping((target + steal).to_ne_bytes().as_ptr(), tail.add(2), 8);
    *tail.add(10) = 0xFF;
    *tail.add(11) = 0xE0;
    FlushInstructionCache(GetCurrentProcess(), buf as *const c_void, 64);
    buf as usize
}

/// Install the detour on the (possibly thunk-forwarded) implementation
/// behind `export_addr`. Returns the resolved implementation address
/// on success so the caller can avoid double-patching one address via
/// two exports, or 0 on refusal/failure.
unsafe fn install_hook(export_addr: usize, hook: usize, tramp_slot: &AtomicUsize) -> usize {
    if export_addr == 0 {
        return 0;
    }
    let target = follow_jumps(export_addr);
    let steal = match prologue_steal(target) {
        Some(n) => n,
        None => {
            plog(root(), "detour refused: prologue not provably copyable");
            return 0;
        }
    };
    let tramp = make_trampoline(target, steal);
    if tramp == 0 {
        return 0;
    }
    tramp_slot.store(tramp, Ordering::SeqCst);
    let mut old = 0u32;
    if VirtualProtect(target as *mut c_void, steal, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
        return 0;
    }
    let p = target as *mut u8;
    *p = 0x48;
    *p.add(1) = 0xB8;
    core::ptr::copy_nonoverlapping(hook.to_ne_bytes().as_ptr(), p.add(2), 8);
    *p.add(10) = 0xFF;
    *p.add(11) = 0xE0;
    let mut dummy = 0u32;
    VirtualProtect(target as *mut c_void, steal, old, &mut dummy);
    FlushInstructionCache(GetCurrentProcess(), target as *const c_void, steal);
    target
}

unsafe extern "C" fn hook_jit_init_version(name: *const c_char, version: *const c_char) -> MonoDomain {
    let tramp = TRAMP_INIT_VERSION.load(Ordering::SeqCst);
    let orig: MonoJitInit = core::mem::transmute(tramp);
    let domain = orig(name, version);
    if !domain.is_null() {
        invoke_entrypoint(domain);
    }
    domain
}

unsafe extern "C" fn hook_jit_init(name: *const c_char) -> MonoDomain {
    let tramp = TRAMP_INIT.load(Ordering::SeqCst);
    // mono_jit_init forwards a null version in our trampoline call shape;
    // the real export takes (domain_name) only, so call it as such.
    let orig: unsafe extern "C" fn(*const c_char) -> MonoDomain = core::mem::transmute(tramp);
    let domain = orig(name);
    if !domain.is_null() {
        invoke_entrypoint(domain);
    }
    domain
}

/// Worker: wait for the Mono module, resolve the embedding API, then arm
/// the init hooks plus the assembly-open post-init invoke point. There
/// is deliberately no worker-thread invoke fallback (see mono_worker).
unsafe extern "system" fn mono_worker(_: *mut c_void) -> u32 {
    let root = root();
    let mut module: Hmodule = core::ptr::null_mut();
    for _ in 0..6000 {
        module = mono_module();
        if !module.is_null() {
            break;
        }
        Sleep(5);
    }
    if module.is_null() {
        plog(root, "mono module never appeared; bootstrap aborted");
        return 0;
    }
    let api = MonoApi {
        domain_get: match resolve(module, "mono_domain_get") {
            Some(f) => f,
            None => {
                plog(root, "mono_domain_get missing; bootstrap aborted");
                return 0;
            }
        },
        thread_attach: resolve(module, "mono_thread_attach")
            .or_else(|| resolve(module, "mono_jit_thread_attach")),
        assembly_open: match resolve(module, "mono_domain_assembly_open") {
            Some(f) => f,
            None => {
                plog(root, "mono_domain_assembly_open missing; bootstrap aborted");
                return 0;
            }
        },
        assembly_image: match resolve(module, "mono_assembly_get_image") {
            Some(f) => f,
            None => return 0,
        },
        class_from_name: match resolve(module, "mono_class_from_name") {
            Some(f) => f,
            None => return 0,
        },
        method_from_name: match resolve(module, "mono_class_get_method_from_name") {
            Some(f) => f,
            None => return 0,
        },
        runtime_invoke: match resolve(module, "mono_runtime_invoke") {
            Some(f) => f,
            None => return 0,
        },
        set_assemblies_path: resolve(module, "mono_set_assemblies_path"),
    };
    // [UnityMono] dll_search_path_override, applied before any game
    // assembly resolves (SPEC S1 lists it as a pre-start Mono option;
    // setting it at module-load time is the earliest point a proxy can
    // reach, and is named as such in the build record).
    let search = get_string(&SEARCH_OVERRIDE).to_string();
    if !search.is_empty() {
        if let Some(set_path) = api.set_assemblies_path {
            let mut buf = [0u8; 1024];
            let b = search.as_bytes();
            if b.len() < 1024 {
                buf[..b.len()].copy_from_slice(b);
                set_path(buf.as_ptr() as *const c_char);
            }
        }
    }
    let asm_open_ptr = api.assembly_open as usize;
    MONO.store(Box::into_raw(Box::new(api)) as usize, Ordering::SeqCst);

    let version_ptr: Option<MonoJitInit> = resolve(module, "mono_jit_init_version");
    let init_ptr: Option<unsafe extern "C" fn(*const c_char) -> MonoDomain> =
        resolve(module, "mono_jit_init");
    // Both exports may thunk into ONE implementation (Unity 2020.3:
    // mono_jit_init is `xor edx,edx; jmp impl`, mono_jit_init_version
    // is `jmp impl`). Patch each distinct implementation once, with
    // the version-shaped hook: the implementation's own signature is
    // (name, version) in both cases.
    let mut hooked = false;
    let mut patched: [usize; 2] = [0, 0];
    if let Some(f) = version_ptr {
        let resolved = install_hook(
            f as usize,
            hook_jit_init_version as usize,
            &TRAMP_INIT_VERSION,
        );
        if resolved != 0 {
            hooked = true;
            patched[0] = resolved;
        }
    }
    if let Some(f) = init_ptr {
        // Pre-resolve: if this export thunks into the implementation
        // already hooked above, it is covered — installing again would
        // read our own patch bytes as a "prologue".
        let pre = follow_jumps(f as usize);
        if patched.contains(&pre) {
            plog(root, "second export resolves to the hooked implementation; covered");
        } else {
            let resolved = install_hook(f as usize, hook_jit_init as usize, &TRAMP_INIT);
            if resolved != 0 {
                hooked = true;
                patched[1] = resolved;
            }
        }
    }
    // Post-init invoke point (the race cure, second form — see the
    // hook_assembly_open comment): detour mono_domain_assembly_open so
    // that if mono_jit_init ran before the init hooks were installed
    // (seat gate runs 8/10, 2026-12-20: hook armed, never fired), the
    // first game-assembly open still invokes the entrypoint, on the
    // game's own thread, with the runtime fully initialized.
    let asm_resolved = install_hook(
        asm_open_ptr,
        hook_assembly_open as usize,
        &TRAMP_ASM_OPEN,
    );
    if asm_resolved != 0 {
        plog(root, "assembly-open hook armed (post-init invoke point)");
    }
    if hooked {
        plog(root, "mono init hook armed");
        return 0;
    }
    if asm_resolved != 0 {
        plog(root, "init hook failed; assembly-open invoke point stands");
        return 0;
    }
    // No safe invoke point exists. An earlier design polled for the
    // root domain and invoked from this worker thread the moment a
    // domain pointer existed; seat gate run 11 (2026-12-20) proved
    // that unsafe — the domain exists long before the runtime is
    // usable, and the invoke died on a Mono assertion
    // (object.c: `klass' not met) inside the game's process. The
    // runtime's contract is to never take the game down, so with no
    // hook there is no invoke.
    plog(root, "no safe invoke point (both hooks refused); bootstrap skipped");
    0
}

// ------------------------------------------------------------- CoreCLR host
//
// SPEC S10.1 dialect: when doorstop_config.ini carries [Il2Cpp]
// coreclr_path, the proxy hosts the bundled CoreCLR instead of waiting
// for a Mono runtime, and invokes the same entrypoint contract through
// coreclr_create_delegate.

type CoreclrInitialize = unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    i32,
    *const *const c_char,
    *const *const c_char,
    *mut *mut c_void,
    *mut u32,
) -> i32;
type CoreclrCreateDelegate = unsafe extern "C" fn(
    *mut c_void,
    u32,
    *const c_char,
    *const c_char,
    *const c_char,
    *mut *mut c_void,
) -> i32;

unsafe extern "system" fn coreclr_worker(_: *mut c_void) -> u32 {
    let root = root();
    let cfg = load_config(root);
    let corlib_dir = if cfg.il2cpp_corlib_dir.is_empty() {
        format!("{root}dotnet")
    } else if cfg.il2cpp_corlib_dir.contains(':') || cfg.il2cpp_corlib_dir.starts_with('\\') {
        cfg.il2cpp_corlib_dir.clone()
    } else {
        format!("{root}{}", cfg.il2cpp_corlib_dir)
    };
    let coreclr_rel = if cfg.il2cpp_coreclr_path.is_empty() {
        "coreclr.dll".to_string()
    } else {
        cfg.il2cpp_coreclr_path.clone()
    };
    let coreclr_path = if coreclr_rel.contains(':') {
        coreclr_rel.clone()
    } else {
        format!("{corlib_dir}\\{}", coreclr_rel.replace('/', "\\"))
    };
    let w = wide(&coreclr_path);
    let module = LoadLibraryW(w.as_ptr());
    if module.is_null() {
        plog(root, "coreclr: LoadLibrary failed for coreclr.dll");
        return 0;
    }
    let initialize: CoreclrInitialize = match resolve(module, "coreclr_initialize") {
        Some(f) => f,
        None => {
            plog(root, "coreclr: coreclr_initialize missing");
            return 0;
        }
    };
    let create_delegate: CoreclrCreateDelegate = match resolve(module, "coreclr_create_delegate") {
        Some(f) => f,
        None => {
            plog(root, "coreclr: coreclr_create_delegate missing");
            return 0;
        }
    };
    // TRUSTED_PLATFORM_ASSEMBLIES: every DLL in the corlib directory.
    // Enumerated with a bounded directory walk in Rust std (paths here are
    // host paths; under Wine the Z: mapping makes them readable).
    let host_dir = corlib_dir.replace("Z:", "").replace('\\', "/");
    let mut tpa = String::new();
    if let Ok(rd) = std::fs::read_dir(&host_dir) {
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                if n.to_ascii_lowercase().ends_with(".dll") {
                    Some(n)
                } else {
                    None
                }
            })
            .collect();
        names.sort();
        for n in names {
            if !tpa.is_empty() {
                tpa.push(';');
            }
            tpa.push_str(&format!("{corlib_dir}\\{n}"));
        }
    }
    if tpa.is_empty() {
        plog(root, "coreclr: no corlib assemblies found");
        return 0;
    }
    let exe = process_path();
    let mut exe_c = [0u8; 1024];
    let eb = exe.as_bytes();
    if eb.len() >= 1024 {
        return 0;
    }
    exe_c[..eb.len()].copy_from_slice(eb);
    let friendly = b"EstateDoorstop\0";
    let key1 = b"TRUSTED_PLATFORM_ASSEMBLIES\0";
    let key2 = b"APP_PATHS\0";
    let target = get_string(&TARGET).to_string();
    let target_dir = target[..target.rfind('\\').map(|i| i + 1).unwrap_or(0)].to_string();
    let mut tpa_c = vec![0u8; tpa.len() + 1];
    tpa_c[..tpa.len()].copy_from_slice(tpa.as_bytes());
    let mut app_c = vec![0u8; target_dir.len() + 1];
    app_c[..target_dir.len()].copy_from_slice(target_dir.as_bytes());
    let keys: [*const c_char; 2] = [key1.as_ptr() as *const c_char, key2.as_ptr() as *const c_char];
    let vals: [*const c_char; 2] = [tpa_c.as_ptr() as *const c_char, app_c.as_ptr() as *const c_char];
    let mut host: *mut c_void = core::ptr::null_mut();
    let mut domain_id = 0u32;
    let hr = initialize(
        exe_c.as_ptr() as *const c_char,
        friendly.as_ptr() as *const c_char,
        2,
        keys.as_ptr(),
        vals.as_ptr(),
        &mut host,
        &mut domain_id,
    );
    if hr < 0 || host.is_null() {
        plog(root, &format!("coreclr: initialize failed hr={hr:#x}"));
        return 0;
    }
    // Entrypoint contract, same as Mono: Doorstop.Entrypoint.Start() in
    // the target assembly.
    let asm_name = target
        .rsplit('\\')
        .next()
        .unwrap_or("")
        .trim_end_matches(".dll")
        .to_string();
    let type_name = format!("Doorstop.Entrypoint, {asm_name}");
    let mut tn = vec![0u8; type_name.len() + 1];
    tn[..type_name.len()].copy_from_slice(type_name.as_bytes());
    let method = b"Start\0";
    let delegate_name = b"System.Action\0";
    let mut del: *mut c_void = core::ptr::null_mut();
    let hr = create_delegate(
        host,
        domain_id,
        tn.as_ptr() as *const c_char,
        delegate_name.as_ptr() as *const c_char,
        method.as_ptr() as *const c_char,
        &mut del,
    );
    if hr < 0 || del.is_null() {
        plog(root, &format!("coreclr: create_delegate failed hr={hr:#x}"));
        return 0;
    }
    set_env("DOORSTOP_PROCESS_PATH", &exe);
    set_env("DOORSTOP_INVOKE_DLL_PATH", &target);
    let start: unsafe extern "C" fn() = core::mem::transmute(del);
    start();
    plog(root, "coreclr: Doorstop.Entrypoint.Start() returned");
    0
}

// ---------------------------------------------------------------- DllMain

fn fill_slots() {
    let fallback = fallback_zero as usize;
    for (_, slot) in EXPORTS {
        slot.store(fallback, Ordering::SeqCst);
    }
    let mut sysdir = [0u16; MAX_PATH_W];
    let n = unsafe { GetSystemDirectoryW(sysdir.as_mut_ptr(), MAX_PATH_W as u32) };
    if n == 0 {
        return;
    }
    let dir = wide_to_string(&sysdir);
    let real = format!("{dir}\\winhttp.dll");
    let w = wide(&real);
    let module = unsafe { LoadLibraryW(w.as_ptr()) };
    if module.is_null() {
        return;
    }
    for (name, slot) in EXPORTS {
        let mut cname = [0u8; 64];
        let b = name.as_bytes();
        if b.len() >= 64 {
            continue;
        }
        cname[..b.len()].copy_from_slice(b);
        let p = unsafe { GetProcAddress(module, cname.as_ptr() as *const c_char) };
        if !p.is_null() {
            slot.store(p as usize, Ordering::SeqCst);
        }
    }
}

static SELF_MODULE: AtomicUsize = AtomicUsize::new(0);

#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(module: Hmodule, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason != DLL_PROCESS_ATTACH {
        return 1;
    }
    DisableThreadLibraryCalls(module);
    SELF_MODULE.store(module as usize, Ordering::SeqCst);
    fill_slots();

    let root = module_dir(module);
    if root.is_empty() {
        return 1;
    }
    ROOT.store(leak_string(root.clone()) as usize, Ordering::SeqCst);
    let cfg = load_config(&root);
    if !cfg.enabled {
        plog(&root, "disabled by doorstop_config.ini; proxy inert");
        return 1;
    }
    if env_present("DOORSTOP_DISABLE") && !cfg.ignore_disable_switch {
        plog(&root, "DOORSTOP_DISABLE set; proxy inert");
        return 1;
    }
    if cfg.target_assembly.is_empty() {
        plog(&root, "no target_assembly in doorstop_config.ini; proxy inert");
        return 1;
    }
    let target = if cfg.target_assembly.contains(':') {
        cfg.target_assembly.clone()
    } else {
        format!("{root}{}", cfg.target_assembly.replace('/', "\\"))
    };
    TARGET.store(leak_string(target) as usize, Ordering::SeqCst);
    if !cfg.dll_search_path_override.is_empty() {
        SEARCH_OVERRIDE.store(
            leak_string(cfg.dll_search_path_override.clone()) as usize,
            Ordering::SeqCst,
        );
    }
    let il2cpp = !cfg.il2cpp_coreclr_path.is_empty() || !cfg.il2cpp_corlib_dir.is_empty();
    plog(
        &root,
        &format!(
            "armed: mode={} target={}",
            if il2cpp { "coreclr" } else { "mono" },
            get_string(&TARGET)
        ),
    );
    let start: unsafe extern "system" fn(*mut c_void) -> u32 =
        if il2cpp { coreclr_worker } else { mono_worker };
    CreateThread(
        core::ptr::null_mut(),
        0,
        start,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
    );
    1
}
