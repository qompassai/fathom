//! fathom-watch-fixture: the estate-built test target
//! for the watchpoint family (lane L4 gates). A small
//! binary with one planted field touched by exactly two
//! functions — a writer and a reader, each performing
//! exactly one volatile access per call — run inside
//! the seat by the test harness, never a corpus binary.
//!
//! The fixture grants PR_SET_PTRACER_ANY at startup:
//! under Yama ptrace_scope=1 the watch agent (a sibling
//! process, spawned by the server) may only attach to a
//! target that is its descendant, covered by
//! CAP_SYS_PTRACE, or cooperating via PR_SET_PTRACER.
//! The fixture is the cooperating seat target; an
//! uncooperative target refuses at attach and the tool
//! names the refusal.
//!
//! Behaviour: prints one JSON line to stdout naming its
//! pid, the field address, and the writer/reader
//! function addresses, then polls a control file
//! (argv[1]) every 10 ms:
//!   `write:<n>` — call the writer n times (values 1..=n)
//!   `read:<n>`  — call the reader n times
//!   `quit`      — exit
//! Any other content is ignored. The field is touched
//! nowhere else, so hit counts are exact by construction.

use std::io::Write;

static mut FIELD: u64 = 0;

#[inline(never)]
fn plant_write(value: u64) {
    // Exactly one volatile store.
    unsafe { std::ptr::write_volatile(&raw mut FIELD, value) }
}

#[inline(never)]
fn plant_read() -> u64 {
    // Exactly one volatile load.
    unsafe { std::ptr::read_volatile(&raw const FIELD) }
}

fn main() {
    // Cooperate with the seat's tracer (see header).
    unsafe {
        libc::prctl(libc::PR_SET_PTRACER, !0u64 as usize, 0, 0, 0);
    }
    let args: Vec<String> = std::env::args().collect();
    let control = args.get(1).cloned().unwrap_or_default();

    let line = format!(
        "{{\"pid\":{},\"field_addr\":{},\"writer_fn\":{},\"reader_fn\":{}}}",
        std::process::id(),
        (&raw const FIELD) as u64,
        (plant_write as *const () as usize) as u64,
        (plant_read as *const () as usize) as u64,
    );
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    writeln!(lock, "{line}").unwrap();
    lock.flush().unwrap();

    let mut seen = String::new();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(10));
        let Ok(text) = std::fs::read_to_string(&control) else {
            continue;
        };
        let text = text.trim().to_string();
        if text == seen {
            continue;
        }
        seen = text.clone();
        if let Some(n) = text.strip_prefix("write:") {
            if let Ok(n) = n.parse::<u64>() {
                for value in 1..=n {
                    plant_write(value);
                }
            }
        } else if let Some(n) = text.strip_prefix("read:") {
            if let Ok(n) = n.parse::<u64>() {
                for _ in 0..n {
                    std::hint::black_box(plant_read());
                }
            }
        } else if text == "quit" {
            return;
        }
    }
}
