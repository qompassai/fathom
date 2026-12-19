//! fathom-watch-agent: the ptrace engine of the
//! watchpoint family (Cheat Engine programme design §2,
//! lane L4). A small helper binary driven by the
//! fathom-observe library over a line-JSON stdio
//! protocol; it exists because the workspace forbids
//! `unsafe_code` in library crates and `libc::ptrace`
//! is an unsafe API — this bin is the family's one
//! unsafe surface, kept small and auditable.
//!
//! Usage: `fathom-watch-agent <pid>` — attaches to
//! every thread of the target, then serves commands on
//! stdin (one JSON object per line):
//!
//!   {"seq":N,"cmd":"set","watch":"<id>","address":A,
//!    "kind":"write|access","size":S}
//!     -> {"reply":N,"ok":true,"slot":K,
//!         "threads_covered":T}
//!   {"seq":N,"cmd":"clear","watch":"<id>"}
//!     -> {"reply":N,"ok":true}
//!   {"cmd":"shutdown"}  (detach and exit)
//!
//! Unsolicited events on stdout:
//!   {"event":"hit","watch":"<id>","tid":T,"rip":R,
//!    "window_base":B,"window":"<hex>","regs":{...},
//!    "stack":"<hex>"}
//!   {"event":"exited"}
//!   {"event":"attach_failed","message":"..."}
//!
//! The agent writes nothing to the target: no memory
//! writes, no code patching. It programs the x86-64
//! debug registers, resumes the target after every
//! stop, passes the target's own signals through
//! (except the SIGSTOP family, which ptrace consumes),
//! and detaches — watchpoints cleared — on shutdown,
//! on stdin EOF, and on every error path out of main.
//!
//! Under Yama ptrace_scope=1 the agent must be the
//! target's ancestor, hold CAP_SYS_PTRACE, or be
//! granted via PR_SET_PTRACER; an attach refusal is
//! reported as `attach_failed` with the cause named.

use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
use std::os::unix::fs::FileExt;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fathom_core::limits::{WATCH_STACK_SNAPSHOT_BYTES, WATCH_THREADS_MAX};
use fathom_observe::watchpoint::{
    WATCH_DECODE_WINDOW_BYTES, WATCH_SLOTS, WatchKind, dr7_with_slot,
};

const DR7_RESERVED: u64 = 0x400; // bit 10 is always 1
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// ptrace wrappers (the unsafe surface)
// ---------------------------------------------------------------------------

fn errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

fn ptrace(request: u32, tid: u32, addr: usize, data: usize) -> Result<i64, i32> {
    unsafe {
        *libc::__errno_location() = 0;
        let rc = libc::ptrace(
            request as libc::c_uint,
            tid as i32,
            addr as *mut libc::c_void,
            data as *mut libc::c_void,
        );
        if rc == -1 {
            let e = errno();
            if e != 0 {
                return Err(e);
            }
        }
        Ok(rc)
    }
}

fn dr_offset(index: usize) -> usize {
    std::mem::offset_of!(libc::user, u_debugreg) + index * 8
}

fn peek_dr(tid: u32, index: usize) -> Result<u64, i32> {
    ptrace(libc::PTRACE_PEEKUSER, tid, dr_offset(index), 0).map(|v| v as u64)
}

fn poke_dr(tid: u32, index: usize, value: u64) -> Result<(), i32> {
    ptrace(libc::PTRACE_POKEUSER, tid, dr_offset(index), value as usize).map(|_| ())
}

fn get_regs(tid: u32) -> Result<libc::user_regs_struct, i32> {
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    ptrace(
        libc::PTRACE_GETREGS,
        tid,
        0,
        &mut regs as *mut libc::user_regs_struct as usize,
    )?;
    Ok(regs)
}

fn cont(tid: u32, signal: i32) -> Result<(), i32> {
    ptrace(libc::PTRACE_CONT, tid, 0, signal as usize).map(|_| ())
}

fn detach(tid: u32) -> Result<(), i32> {
    ptrace(libc::PTRACE_DETACH, tid, 0, 0).map(|_| ())
}

fn tgkill(pid: u32, tid: u32, signal: i32) {
    unsafe {
        libc::syscall(libc::SYS_tgkill, pid as i32, tid as i32, signal);
    }
}

/// One waitpid reap: (tid, status) or None when no
/// event is pending (WNOHANG) / no children remain.
fn reap(blocking: bool) -> Option<(u32, i32)> {
    let mut status: i32 = 0;
    let flags = libc::__WALL | if blocking { 0 } else { libc::WNOHANG };
    let rc = unsafe { libc::waitpid(-1, &mut status as *mut i32, flags) };
    if rc <= 0 {
        return None;
    }
    Some((rc as u32, status))
}

fn stopped_signal(status: i32) -> Option<i32> {
    if libc::WIFSTOPPED(status) {
        Some(libc::WSTOPSIG(status))
    } else {
        None
    }
}

fn has_exited(status: i32) -> bool {
    libc::WIFEXITED(status) || libc::WIFSIGNALED(status)
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn emit(message: &Value) {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = writeln!(lock, "{message}");
    let _ = lock.flush();
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ---------------------------------------------------------------------------
// Tracer state
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ArmedWatch {
    watch_id: String,
    address: u64,
    kind: WatchKind,
    size: u64,
}

struct Tracer {
    pid: u32,
    tids: Vec<u32>,
    slots: [Option<ArmedWatch>; WATCH_SLOTS as usize],
    /// Threads currently held stopped by the agent
    /// (during arm/disarm programming).
    held: HashSet<u32>,
    /// Signals owed to a thread when it is next resumed
    /// (consumed at a stop the agent provoked).
    pending_signal: HashMap<u32, i32>,
    exited: bool,
}

impl Tracer {
    /// Program every thread's debug registers from the
    /// current slot table. Threads must be stopped.
    fn program_all(&self) {
        let mut dr7 = DR7_RESERVED;
        for (slot, watch) in self.slots.iter().enumerate() {
            if let Some(watch) = watch {
                dr7 = dr7_with_slot(dr7, slot as u8, watch.kind, watch.size);
            }
        }
        for &tid in &self.tids {
            for (slot, watch) in self.slots.iter().enumerate() {
                let address = watch.as_ref().map(|w| w.address).unwrap_or(0);
                let _ = poke_dr(tid, slot, address);
            }
            let _ = poke_dr(tid, 6, 0); // DR6: clear hit status
            let _ = poke_dr(tid, 7, dr7);
        }
    }

    /// Stop every thread (SIGSTOP via tgkill) and pump
    /// events until all are held. Hits arriving during
    /// the pump are still emitted; their threads are
    /// left held rather than resumed.
    fn stop_all(&mut self) -> Result<(), String> {
        for &tid in &self.tids {
            if !self.held.contains(&tid) {
                tgkill(self.pid, tid, libc::SIGSTOP);
            }
        }
        let deadline = Instant::now() + STOP_TIMEOUT;
        loop {
            if self.tids.iter().all(|tid| self.held.contains(tid)) {
                return Ok(());
            }
            if Instant::now() > deadline {
                let missing: Vec<u32> = self
                    .tids
                    .iter()
                    .filter(|tid| !self.held.contains(tid))
                    .copied()
                    .collect();
                return Err(format!(
                    "target thread(s) {missing:?} did not stop within {STOP_TIMEOUT:?}"
                ));
            }
            match reap(true) {
                Some((tid, status)) => self.handle_event(tid, status, true),
                None => return Err("target vanished while stopping it".to_string()),
            }
        }
    }

    /// Resume every held thread, delivering any signal
    /// it is owed.
    fn resume_all(&mut self) {
        let held: Vec<u32> = self.held.drain().collect();
        for tid in held {
            let signal = self.pending_signal.remove(&tid).unwrap_or(0);
            let _ = cont(tid, signal);
        }
    }

    /// Detach from every thread, watchpoints cleared.
    fn detach_all(&mut self) {
        let _ = self.stop_all();
        self.slots = Default::default();
        // Program with an empty slot table: DRs zeroed,
        // DR7 back to its reserved-bit-only value.
        self.program_all();
        self.resume_all();
        let tids = std::mem::take(&mut self.tids);
        for tid in tids {
            let _ = detach(tid);
        }
    }

    /// Handle one waitpid event. `holding` is true while
    /// stop_all is pumping: stops are then held, not
    /// resumed.
    fn handle_event(&mut self, tid: u32, status: i32, holding: bool) {
        if has_exited(status) {
            self.tids.retain(|&t| t != tid);
            self.held.remove(&tid);
            if tid == self.pid || self.tids.is_empty() {
                self.exited = true;
            }
            return;
        }
        let Some(signal) = stopped_signal(status) else {
            return;
        };
        if signal == libc::SIGTRAP {
            // A watchpoint trap: emit the hit. A foreign
            // trap (no slot fired, e.g. an int3 in the
            // target) is delivered to the target on
            // resume; while programming it is swallowed
            // (the stop was provoked by us).
            let fired = self.emit_hit(tid);
            if holding {
                self.held.insert(tid);
            } else if fired == 0 {
                let _ = cont(tid, libc::SIGTRAP);
            } else {
                let _ = cont(tid, 0);
            }
            return;
        }
        if signal == libc::SIGSTOP
            || signal == libc::SIGTSTP
            || signal == libc::SIGTTIN
            || signal == libc::SIGTTOU
        {
            // ptrace consumes the stop family: our own
            // attach/programming stops land here, and a
            // genuine operator stop is reported to no
            // one — the census resumes the target.
            if holding {
                self.held.insert(tid);
            } else {
                let _ = cont(tid, 0);
            }
            return;
        }
        // Any other signal is the target's own: deliver
        // it on resume (now, or after programming).
        if holding {
            self.pending_signal.insert(tid, signal);
            self.held.insert(tid);
        } else {
            let _ = cont(tid, signal);
        }
    }

    /// Emit the hit event for a SIGTRAP stop on `tid`:
    /// fired slots from DR6, registers, code window,
    /// stack snapshot. DR6 is cleared before resuming.
    fn emit_hit(&mut self, tid: u32) -> u64 {
        let dr6 = peek_dr(tid, 6).unwrap_or(0);
        let _ = poke_dr(tid, 6, 0);
        let fired = dr6 & 0xF;
        if fired == 0 {
            return 0;
        }
        let regs = match get_regs(tid) {
            Ok(regs) => regs,
            Err(_) => return fired,
        };
        let rip = regs.rip;
        let window_base = rip.saturating_sub(16);
        let window = read_memory(self.pid, window_base, WATCH_DECODE_WINDOW_BYTES);
        let stack = read_memory(self.pid, regs.rsp, WATCH_STACK_SNAPSHOT_BYTES);
        let regs_json = json!({
            "rax": regs.rax, "rbx": regs.rbx, "rcx": regs.rcx, "rdx": regs.rdx,
            "rsi": regs.rsi, "rdi": regs.rdi, "rbp": regs.rbp, "rsp": regs.rsp,
            "r8": regs.r8, "r9": regs.r9, "r10": regs.r10, "r11": regs.r11,
            "r12": regs.r12, "r13": regs.r13, "r14": regs.r14, "r15": regs.r15,
            "rip": regs.rip, "eflags": regs.eflags, "orig_rax": regs.orig_rax,
        });
        for (slot, watch) in self.slots.iter().enumerate() {
            if fired & (1 << slot) == 0 {
                continue;
            }
            if let Some(watch) = watch {
                emit(&json!({
                    "event": "hit",
                    "watch": watch.watch_id,
                    "tid": tid,
                    "rip": rip,
                    "window_base": window_base,
                    "window": hex_encode(&window),
                    "regs": regs_json,
                    "stack": hex_encode(&stack),
                }));
            }
        }
        fired
    }
}

/// Read target memory via /proc/<pid>/mem (a read-only
/// operation; short reads at page edges return what
/// could be read).
fn read_memory(pid: u32, address: u64, len: usize) -> Vec<u8> {
    let Ok(file) = std::fs::File::open(format!("/proc/{pid}/mem")) else {
        return Vec::new();
    };
    let mut buf = vec![0u8; len];
    match file.read_at(&mut buf, address) {
        Ok(read) => {
            buf.truncate(read);
            buf
        }
        Err(_) => Vec::new(),
    }
}

/// Enumerate the target's thread ids.
fn list_tids(pid: u32) -> Vec<u32> {
    let mut tids = Vec::new();
    if let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/task")) {
        for entry in entries.flatten() {
            if let Ok(tid) = entry.file_name().to_string_lossy().parse::<u32>() {
                tids.push(tid);
            }
        }
    }
    tids.sort_unstable();
    tids
}

/// Attach to every thread of the target. On failure the
/// cause is emitted as `attach_failed` and the process
/// exits non-zero; partial attaches are rolled back.
fn attach_all(pid: u32) -> Result<Tracer, String> {
    let tids = list_tids(pid);
    if tids.is_empty() {
        return Err(format!(
            "target process {pid} has no threads (it exited before attach)"
        ));
    }
    if tids.len() > WATCH_THREADS_MAX {
        return Err(format!(
            "target process {pid} presents {} threads, over the attach bound {}",
            tids.len(),
            WATCH_THREADS_MAX
        ));
    }
    let mut attached: Vec<u32> = Vec::new();
    for &tid in &tids {
        match ptrace(libc::PTRACE_ATTACH, tid, 0, 0) {
            Ok(_) => attached.push(tid),
            Err(libc::ESRCH) => {
                // A non-main thread that exited between
                // enumeration and attach: skip it; the
                // covered count names the difference.
                if tid == pid {
                    return Err(format!("target process {pid} exited before attach"));
                }
            }
            Err(libc::EPERM) => {
                for done in &attached {
                    let _ = detach(*done);
                }
                return Err(format!(
                    "ptrace attach to target process {pid} refused (EPERM): under Yama ptrace_scope the tracer must be the target's ancestor, hold CAP_SYS_PTRACE, or be granted via PR_SET_PTRACER; the seat target granted none of these"
                ));
            }
            Err(e) => {
                for done in &attached {
                    let _ = detach(*done);
                }
                return Err(format!(
                    "ptrace attach to target process {pid} thread {tid} failed with errno {e}"
                ));
            }
        }
    }
    let mut tracer = Tracer {
        pid,
        tids: attached.clone(),
        slots: Default::default(),
        held: HashSet::new(),
        pending_signal: HashMap::new(),
        exited: false,
    };
    // Consume every thread's attach stop in one pump,
    // remembering any real signal that raced us so it
    // can be delivered on the first resume. A foreign
    // SIGTRAP in this window predates any watch: it is
    // swallowed (the stop was provoked by the attach).
    let mut stopped: HashSet<u32> = HashSet::new();
    let deadline = Instant::now() + STOP_TIMEOUT;
    while !attached.iter().all(|tid| stopped.contains(tid)) {
        if Instant::now() > deadline {
            tracer.detach_all();
            return Err("target threads did not report their attach stops".to_string());
        }
        match reap(true) {
            Some((tid, status)) => {
                if has_exited(status) {
                    tracer.tids.retain(|&t| t != tid);
                    if tid == pid {
                        return Err(format!("target process {pid} exited during attach"));
                    }
                    stopped.insert(tid);
                    continue;
                }
                let Some(signal) = stopped_signal(status) else {
                    continue;
                };
                if signal != libc::SIGSTOP && signal != libc::SIGTRAP {
                    tracer.pending_signal.insert(tid, signal);
                }
                tracer.held.insert(tid);
                stopped.insert(tid);
            }
            None => {
                tracer.detach_all();
                return Err("target vanished during attach".to_string());
            }
        }
    }
    tracer.resume_all();
    Ok(tracer)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(pid) = args.get(1).and_then(|a| a.parse::<u32>().ok()) else {
        emit(&json!({"event": "attach_failed", "message": "usage: fathom-watch-agent <pid>"}));
        std::process::exit(2);
    };
    // Command channel: a stdin reader thread forwards
    // parsed commands; EOF closes the channel, which
    // main treats as shutdown.
    let (tx, rx) = mpsc::channel::<Value>();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            if let Ok(value) = serde_json::from_str::<Value>(&line)
                && tx.send(value).is_err() {
                    break;
                }
        }
    });
    let mut tracer = match attach_all(pid) {
        Ok(tracer) => tracer,
        Err(message) => {
            emit(&json!({"event": "attach_failed", "message": message}));
            std::process::exit(2);
        }
    };
    loop {
        // Drain pending target events.
        let mut progressed = false;
        while let Some((tid, status)) = reap(false) {
            tracer.handle_event(tid, status, false);
            progressed = true;
            if tracer.exited {
                break;
            }
        }
        if tracer.exited {
            emit(&json!({"event": "exited"}));
            return;
        }
        // Serve one command if one is waiting.
        match rx.try_recv() {
            Ok(command) => {
                progressed = true;
                if handle_command(&mut tracer, &command) {
                    return; // shutdown served
                }
                if tracer.exited {
                    emit(&json!({"event": "exited"}));
                    return;
                }
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => {
                // The library went away: detach cleanly.
                tracer.detach_all();
                return;
            }
        }
        if !progressed {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Serve one command; returns true when the agent
/// should exit (shutdown).
fn handle_command(tracer: &mut Tracer, command: &Value) -> bool {
    let seq = command.get("seq").cloned().unwrap_or(Value::Null);
    match command.get("cmd").and_then(Value::as_str) {
        Some("set") => {
            let watch_id = command
                .get("watch")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let kind_text = command.get("kind").and_then(Value::as_str).unwrap_or("");
            let kind = match kind_text {
                "write" => WatchKind::Write,
                "access" => WatchKind::Access,
                _ => {
                    emit(&json!({"reply": seq, "ok": false,
                        "error": format!("agent: kind '{kind_text}' is not supported")}));
                    return false;
                }
            };
            let watch = ArmedWatch {
                watch_id: watch_id.clone(),
                address: command.get("address").and_then(Value::as_u64).unwrap_or(0),
                kind,
                size: command.get("size").and_then(Value::as_u64).unwrap_or(0),
            };
            // Idempotent re-arm of the same watch.
            if let Some((slot, _)) = tracer
                .slots
                .iter()
                .enumerate()
                .find(|(_, w)| w.as_ref().map(|w| w.watch_id == watch_id).unwrap_or(false))
            {
                emit(&json!({"reply": seq, "ok": true, "slot": slot,
                    "threads_covered": tracer.tids.len()}));
                return false;
            }
            let Some(slot) = tracer.slots.iter().position(|w| w.is_none()) else {
                emit(
                    &json!({"reply": seq, "ok": false, "code": "slots_exhausted",
                    "error": "all 4 hardware watchpoint slots are in use on this target and no software fallback is armed in this build; clear a watch first"}),
                );
                return false;
            };
            if let Err(message) = tracer.stop_all() {
                tracer.resume_all();
                emit(&json!({"reply": seq, "ok": false, "error": message}));
                return false;
            }
            tracer.slots[slot] = Some(watch);
            tracer.program_all();
            tracer.resume_all();
            emit(&json!({"reply": seq, "ok": true, "slot": slot,
                "threads_covered": tracer.tids.len()}));
            false
        }
        Some("clear") => {
            let watch_id = command
                .get("watch")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let Some((slot, _)) = tracer
                .slots
                .iter()
                .enumerate()
                .find(|(_, w)| w.as_ref().map(|w| w.watch_id == watch_id).unwrap_or(false))
            else {
                emit(&json!({"reply": seq, "ok": false,
                    "error": format!("agent: watch '{watch_id}' is not armed")}));
                return false;
            };
            if let Err(message) = tracer.stop_all() {
                tracer.resume_all();
                emit(&json!({"reply": seq, "ok": false, "error": message}));
                return false;
            }
            tracer.slots[slot] = None;
            tracer.program_all();
            tracer.resume_all();
            emit(&json!({"reply": seq, "ok": true}));
            false
        }
        Some("shutdown") => {
            emit(&json!({"reply": seq, "ok": true}));
            tracer.detach_all();
            true
        }
        _ => false,
    }
}
