//! ADR 0049 regression: a FIFO in a read-only image two compartments
//! share. Keel only.
//!
//! - `fifopeer hold` (compartment A): opens `/fifo` for reading and
//!   writing (which never waits), writes `secret`, writes `/wrote`, and
//!   keeps the FIFO open until `/stop` appears (up to 120 s). Exit 0.
//! - `fifopeer peek` (compartment B, over the same image): opens `/fifo`
//!   for reading without waiting. Its pipe must be its own: empty, with no
//!   writer, so a read is end of file (0), never A's bytes (exit 1). Then
//!   its own FIFO works: written and read back within B (exit 2 if not).
//!   Exit 0.
#![no_std]
#![no_main]

use keel_rt::Startup;
use keel_rt::sys::{self, AT_FDCWD, O_CREAT, O_RDONLY, O_RDWR, O_WRONLY};

const O_NONBLOCK: u64 = 0o4000;

fn exists(path: &core::ffi::CStr) -> bool {
    let fd = sys::openat(AT_FDCWD, path, O_RDONLY, 0);
    if fd >= 0 {
        sys::close(fd as i32);
    }
    fd >= 0
}

fn main(startup: &Startup) -> i32 {
    match startup.args().nth(1) {
        Some(b"hold") => {
            let fd = sys::openat(AT_FDCWD, c"/fifo", O_RDWR, 0);
            if fd < 0 || sys::write(fd as i32, b"secret") != 6 {
                return 10;
            }
            let w = sys::openat(AT_FDCWD, c"/wrote", O_WRONLY | O_CREAT, 0o644);
            if w < 0 {
                return 11;
            }
            for _ in 0..12000 {
                if exists(c"/stop") {
                    return 0;
                }
                let mut req = [0u8; 16];
                req[8..].copy_from_slice(&10_000_000u64.to_le_bytes());
                sys::nanosleep(&req, None);
            }
            12
        }
        Some(b"peek") => {
            let fd = sys::openat(AT_FDCWD, c"/fifo", O_RDONLY | O_NONBLOCK, 0);
            if fd < 0 {
                return 20;
            }
            let mut buf = [0u8; 16];
            let n = sys::read(fd as i32, &mut buf);
            if n != 0 {
                // A's bytes (6), or a writer there (EAGAIN): one pipe.
                sys::write_number(b"fifopeer: read ", n.unsigned_abs(), b"\n");
                return 1;
            }
            let w = sys::openat(AT_FDCWD, c"/fifo", O_RDWR, 0);
            if w < 0 || sys::write(w as i32, b"mine") != 4 {
                return 21;
            }
            let n = sys::read(fd as i32, &mut buf);
            if n != 4 || &buf[..4] != b"mine" {
                return 2;
            }
            0
        }
        _ => 90,
    }
}

keel_rt::main!(main);
