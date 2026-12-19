//! fathom-patch-fixture: the estate-built test target for
//! the patch-script family (lane L6 gates). A small
//! binary with planted patch sites at printed addresses,
//! run inside the seat by the test harness — never a
//! corpus binary.
//!
//! Sites:
//!   - `data_addr`: 16 planted bytes in a writable
//!     static (the AOB / byte-exactness site).
//!   - `ro_addr`: 8 planted bytes in a read-only static
//!     (the module_offset site; patching it exercises the
//!     write path against a non-writable mapping).
//!   - `chain_site_addr`: 8 planted bytes inside a heap
//!     cell two pointer hops from a static root (the
//!     pointer_chain site). The root static's address is
//!     printed as `root_addr`; the harness derives the
//!     chain from the target's maps.
//!   - `counter_addr`: a u64 the control file can set,
//!     proving the target's unrelated state survives a
//!     patch cycle untouched.
//!
//! Behaviour: prints one JSON line to stdout naming its
//! pid and the site addresses, then polls a control file
//! (argv[1]) every 10 ms:
//!   `set:<u64>`  — set the counter planted value
//!   `quit`       — exit
//! Any other content is ignored.

use std::io::Write;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

static DATA_SITE: [AtomicU8; 16] = [
    AtomicU8::new(0xF0),
    AtomicU8::new(0x9F),
    AtomicU8::new(0xA5),
    AtomicU8::new(0xB6),
    AtomicU8::new(0x11),
    AtomicU8::new(0x22),
    AtomicU8::new(0x33),
    AtomicU8::new(0x44),
    AtomicU8::new(0x55),
    AtomicU8::new(0x66),
    AtomicU8::new(0x77),
    AtomicU8::new(0x88),
    AtomicU8::new(0x99),
    AtomicU8::new(0xAA),
    AtomicU8::new(0xBB),
    AtomicU8::new(0xCC),
];
static RO_SITE: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
static COUNTER: AtomicU64 = AtomicU64::new(0);
static ROOT: AtomicU64 = AtomicU64::new(0);

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let control = args.get(1).cloned().unwrap_or_default();

    // Heap chain: ROOT -> block A; A[0] = block B;
    // B + 8 holds the planted chain-site bytes.
    let block_b: &'static mut [u8; 16] = Box::leak(Box::new([
        0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        0x58,
    ]));
    let mut block_a: Box<[u64; 2]> = Box::new([0, 0]);
    block_a[0] = block_b.as_ptr() as u64;
    let block_a: &'static [u64; 2] = Box::leak(block_a);
    ROOT.store(block_a.as_ptr() as u64, Ordering::SeqCst);
    let chain_site_addr = block_b.as_ptr() as usize + 8;

    let line = format!(
        "{{\"pid\":{},\"data_addr\":{},\"ro_addr\":{},\"counter_addr\":{},\"root_addr\":{},\"chain_site_addr\":{}}}",
        std::process::id(),
        DATA_SITE.as_ptr() as usize,
        RO_SITE.as_ptr() as usize,
        &COUNTER as *const AtomicU64 as usize,
        &ROOT as *const AtomicU64 as usize,
        chain_site_addr,
    );
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    writeln!(lock, "{line}").unwrap();
    lock.flush().unwrap();

    loop {
        std::thread::sleep(std::time::Duration::from_millis(10));
        // Keep the planted state live and observable.
        std::hint::black_box(DATA_SITE[0].load(Ordering::SeqCst));
        std::hint::black_box(COUNTER.load(Ordering::SeqCst));
        std::hint::black_box(ROOT.load(Ordering::SeqCst));
        let Ok(text) = std::fs::read_to_string(&control) else {
            continue;
        };
        let text = text.trim();
        if let Some(n) = text.strip_prefix("set:") {
            if let Ok(v) = n.parse::<u64>() {
                COUNTER.store(v, Ordering::SeqCst);
            }
        } else if text == "quit" {
            return;
        }
    }
}
