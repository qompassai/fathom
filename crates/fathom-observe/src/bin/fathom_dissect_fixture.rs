//! fathom-dissect-fixture: the estate-built test target
//! for the dissect family (lane L3 gates). Three
//! instances of one planted 64-byte structure in a
//! single mmap'd arena; the instances are identical in
//! every byte except the i32 counter at +0x24 (100, 250,
//! -7), so a multi-instance comparison must isolate
//! exactly that field. Run inside the seat by the test
//! harness, never a corpus binary.
//!
//! Planted layout (offsets from the instance base):
//!
//! - `0x00` u32 id = 0xDEADBEEF
//! - `0x04` u16 flags = 0x1234
//! - `0x06` bytes pad\[2\] = 0, 0
//! - `0x08` u64 big = 0x0102030405060708
//! - `0x10` ptr next = the arena base (instance 1) in
//!   all three instances, so the pointer value itself
//!   is stable across instances
//! - `0x18` f64 precise = PI
//! - `0x20` f32 ratio = 1.5
//! - `0x24` i32 counter = 100 / 250 / -7 (the one
//!   differing field; 4-aligned only, after the float)
//! - `0x28` char tag\[8\] = "SeatL3!\0"
//! - `0x30` nested: u32 a = 0xCAFEBABE
//! - `0x34` nested: bytes pad\[4\] (the nested struct's
//!   own alignment padding)
//! - `0x38` nested: f64 b = 2.5
//!
//! Behaviour: prints one JSON line naming its pid and
//! the three instance addresses, then polls a control
//! file (argv[1]) for `quit`. The poll loop is
//! allocation-free so repeated reads of an idle fixture
//! are byte-identical.

use std::io::{Read, Seek, SeekFrom, Write};

fn plant(arena: usize, base_off: usize, counter: i32, head: usize) {
    let mut buf = [0u8; 64];
    buf[0x00..0x04].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
    buf[0x04..0x06].copy_from_slice(&0x1234u16.to_le_bytes());
    // 0x06..0x08 stay zero (the pad field).
    buf[0x08..0x10].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    buf[0x10..0x18].copy_from_slice(&(head as u64).to_le_bytes());
    buf[0x18..0x20].copy_from_slice(&std::f64::consts::PI.to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&1.5f32.to_le_bytes());
    buf[0x24..0x28].copy_from_slice(&counter.to_le_bytes());
    buf[0x28..0x30].copy_from_slice(b"SeatL3!\0");
    buf[0x30..0x34].copy_from_slice(&0xCAFEBABEu32.to_le_bytes());
    // 0x34..0x38 stay zero (the nested struct's padding).
    buf[0x38..0x40].copy_from_slice(&2.5f64.to_le_bytes());
    unsafe {
        std::ptr::copy_nonoverlapping(buf.as_ptr(), (arena + base_off) as *mut u8, 64);
    }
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

    plant(arena, 0x000, 100, arena);
    plant(arena, 0x100, 250, arena);
    plant(arena, 0x200, -7, arena);

    let line = format!(
        "{{\"pid\":{},\"arena\":{},\"s1\":{},\"s2\":{},\"s3\":{}}}",
        std::process::id(),
        arena,
        arena,
        arena + 0x100,
        arena + 0x200,
    );
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    writeln!(lock, "{line}").unwrap();
    lock.flush().unwrap();

    // Allocation-free poll loop: the determinism gates
    // need an idle target whose memory does not move.
    let mut control_file = std::fs::File::open(&control).ok();
    let mut buf = [0u8; 64];
    loop {
        std::thread::sleep(std::time::Duration::from_millis(10));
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
