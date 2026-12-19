//! fathom-pointer-fixture: the estate-built test target
//! for the pointer family (lane L2 gates). A small binary
//! with pointer chains of known depth and offsets planted
//! in one mmap'd arena, rooted in statics of the binary
//! itself (module-resident root slots) — run inside the
//! seat by the test harness, never a corpus binary.
//!
//! Arena layout (offsets from the arena base, u64 slots):
//!
//! - `0x000` node1: slot `+0x10` holds `&node2`
//! - `0x100` node2: the depth-2 value cell at `+0x08`
//! - `0x200` m1: slot `+0x08` holds `&m2`
//! - `0x280` m2: slot `+0x18` holds `&m3`
//! - `0x300` m3: the depth-3 value cell at `+0x18`
//! - `0x380` the depth-1 value cell
//! - `0x3C0` decoy slot: holds `&v2 - 0x40` (inside a
//!   wide offset window, outside a narrow one; at wide
//!   windows it forms real alternate routes to v2 via
//!   the chain-3 spine, which the bounds gate checks)
//!
//! Root statics: ROOT1 = &v1 (chain offsets `[0x00]`),
//! ROOT2 = &node1 (offsets `[0x10, 0x08]`), ROOT3 = &m1
//! (offsets `[0x08, 0x18, 0x18]`).
//!
//! Behaviour: prints one JSON line naming its pid, the
//! arena, the three value addresses, the three root-slot
//! addresses, and its own module load base, then polls a
//! control file (argv[1]) for `quit`. The poll loop is
//! allocation-free so two pointermap snapshots of the
//! idle fixture are byte-identical.

use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};

static ROOT1: AtomicU64 = AtomicU64::new(0);
static ROOT2: AtomicU64 = AtomicU64::new(0);
static ROOT3: AtomicU64 = AtomicU64::new(0);

const V1_VALUE: u64 = 0x1111_1111_1111_1111;
const V2_VALUE: u64 = 0x2222_2222_2222_2222;
const V3_VALUE: u64 = 0x3333_3333_3333_3333;

fn slot(arena: usize, offset: usize) -> *mut u64 {
    (arena + offset) as *mut u64
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let control = args.get(1).cloned().unwrap_or_default();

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
    let arena = page as usize;

    unsafe {
        // Zero the arena (a fresh mmap is already zeroed,
        // but the layout below is the contract; state it).
        std::ptr::write_bytes(page as *mut u8, 0, 4096);
        // Chain 2: node1 +0x10 -> node2; value at node2 +0x08.
        slot(arena, 0x010).write((arena + 0x100) as u64);
        slot(arena, 0x108).write(V2_VALUE);
        // Chain 3: m1 +0x08 -> m2; m2 +0x18 -> m3; value at m3 +0x18.
        slot(arena, 0x208).write((arena + 0x280) as u64);
        slot(arena, 0x298).write((arena + 0x300) as u64);
        slot(arena, 0x318).write(V3_VALUE);
        // Depth-1 value cell.
        slot(arena, 0x380).write(V1_VALUE);
        // Decoy: points 0x40 below v2.
        slot(arena, 0x3C0).write((arena + 0x108 - 0x40) as u64);
    }
    ROOT1.store((arena + 0x380) as u64, Ordering::SeqCst);
    ROOT2.store(arena as u64, Ordering::SeqCst);
    ROOT3.store((arena + 0x200) as u64, Ordering::SeqCst);

    // Own module load base: the lowest mapping of our exe
    // path in /proc/self/maps.
    let exe = std::env::current_exe().unwrap();
    let exe_text = exe.display().to_string();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut module_base: u64 = 0;
    for line in maps.lines() {
        let Some(path) = line.split_whitespace().last() else {
            continue;
        };
        if path == exe_text {
            let start = line.split('-').next().unwrap_or("0");
            module_base = u64::from_str_radix(start, 16).unwrap();
            break;
        }
    }
    assert!(module_base > 0, "fixture finds its own module base");

    let line = format!(
        "{{\"pid\":{},\"arena\":{},\"v1_addr\":{},\"v2_addr\":{},\"v3_addr\":{},\
         \"root1_addr\":{},\"root2_addr\":{},\"root3_addr\":{},\"module_base\":{}}}",
        std::process::id(),
        arena,
        arena + 0x380,
        arena + 0x108,
        arena + 0x318,
        &ROOT1 as *const AtomicU64 as usize,
        &ROOT2 as *const AtomicU64 as usize,
        &ROOT3 as *const AtomicU64 as usize,
        module_base,
    );
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    writeln!(lock, "{line}").unwrap();
    lock.flush().unwrap();

    // Allocation-free poll loop: the snapshot determinism
    // gate needs an idle target whose memory does not move.
    let mut control_file = std::fs::File::open(&control).ok();
    let mut buf = [0u8; 64];
    loop {
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::hint::black_box(ROOT1.load(Ordering::SeqCst));
        std::hint::black_box(ROOT2.load(Ordering::SeqCst));
        std::hint::black_box(ROOT3.load(Ordering::SeqCst));
        std::hint::black_box(unsafe { slot(arena, 0x108).read() });
        let Some(file) = control_file.as_mut() else {
            continue;
        };
        if file.seek(SeekFrom::Start(0)).is_err() {
            continue;
        }
        let Ok(n) = file.read(&mut buf) else {
            continue;
        };
        if buf[..n].starts_with(b"quit") {
            return;
        }
    }
}
