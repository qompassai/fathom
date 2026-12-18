//! fathom-scan-fixture: the estate-built test target for the
//! memory-scan family (lane L1 gates). A small binary with
//! planted values at printed addresses, run inside the seat
//! by the test harness — never a corpus binary.
//!
//! Behaviour: prints one JSON line to stdout naming its pid
//! and the addresses of every planted value, then polls a
//! control file (argv[1]) every 10 ms:
//!   `set:<u64>`  — set the counter planted value
//!   `unmap`      — munmap the scratch page (planted u32 777777)
//!   `quit`       — exit
//! Any other content is ignored. The scratch page and the
//! signature bytes exist so the unmapped-mid-scan and AOB
//! adversarial cases run against a real target.

use std::io::Write;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

static PLANTED_U32: AtomicU32 = AtomicU32::new(12_345_678);
static COUNTER: AtomicU64 = AtomicU64::new(0);
static SIG: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
static PLANTED_F64: std::sync::OnceLock<f64> = std::sync::OnceLock::new();

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let control = args.get(1).cloned().unwrap_or_default();
    let _ = PLANTED_F64.set(std::f64::consts::E);

    // Heap-planted value.
    let heap_u32: &'static AtomicU32 = Box::leak(Box::new(AtomicU32::new(424_242)));

    // Scratch page with a planted value, unmapped on command.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert!(page != libc::MAP_FAILED, "fixture mmap failed");
    unsafe {
        (page as *mut u32).write(777_777);
    }

    let line = format!(
        "{{\"pid\":{},\"u32_addr\":{},\"counter_addr\":{},\"f64_addr\":{},\"heap_u32_addr\":{},\"sig_addr\":{},\"scratch_addr\":{}}}",
        std::process::id(),
        &PLANTED_U32 as *const AtomicU32 as usize,
        &COUNTER as *const AtomicU64 as usize,
        PLANTED_F64.get().unwrap() as *const f64 as usize,
        heap_u32 as *const AtomicU32 as usize,
        SIG.as_ptr() as usize,
        page as usize,
    );
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    writeln!(lock, "{line}").unwrap();
    lock.flush().unwrap();

    let mut unmapped = false;
    loop {
        std::thread::sleep(std::time::Duration::from_millis(10));
        // Keep the planted values live and observable.
        std::hint::black_box(PLANTED_U32.load(Ordering::SeqCst));
        std::hint::black_box(COUNTER.load(Ordering::SeqCst));
        let Ok(text) = std::fs::read_to_string(&control) else {
            continue;
        };
        let text = text.trim();
        if let Some(n) = text.strip_prefix("set:") {
            if let Ok(v) = n.parse::<u64>() {
                COUNTER.store(v, Ordering::SeqCst);
            }
        } else if text == "unmap" && !unmapped {
            unmapped = true;
            unsafe {
                libc::munmap(page, 4096);
            }
        } else if text == "quit" {
            return;
        }
    }
}
