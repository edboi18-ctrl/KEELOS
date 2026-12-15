//! Phase 3 audit 4, J2 regression: the lock list of a file in a read-only
//! image is each compartment's own. Keel only; run by
//! `compartment.image_locks` in two compartments laid over one image that
//! holds `/shared`:
//!
//! - `lockshare fill`, in A: one-byte read locks at even offsets until
//!   refused (at the per-file cap, 4,096), then `/filled` and sleep;
//! - `lockshare try`, in B, while A holds them: a read lock on byte 1
//!   (0 if taken, 37 if ENOLCK), and F_GETLK for a write lock over the
//!   whole file reports nothing (exit 50 if it reports a lock: A's would
//!   be visible to B).
//!
//! With a second argument `stdout`, both lock their standard output
//! instead: a file of the system's tree that the kernel hands both
//! compartments (review 3, finding 6, `compartment.handed_locks`), whose
//! lock list must also be each compartment's own.
//!
//! `struct flock` on x86-64: `l_type` at 0, `l_whence` at 2, `l_start`
//! at 8, `l_len` at 16 (`include/uapi/asm-generic/fcntl.h`); F_RDLCK 0,
//! F_WRLCK 1, F_UNLCK 2, F_GETLK 5, F_SETLK 6.
#![no_std]
#![no_main]

use keel_rt::Startup;
use keel_rt::sys::{self, AT_FDCWD, O_CREAT, O_RDONLY, O_WRONLY};

const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const F_GETLK: u32 = 5;
const F_SETLK: u32 = 6;

fn flock(kind: i16, start: i64, len: i64) -> [u8; 32] {
    let mut fl = [0u8; 32];
    fl[0..2].copy_from_slice(&kind.to_le_bytes());
    fl[8..16].copy_from_slice(&start.to_le_bytes());
    fl[16..24].copy_from_slice(&len.to_le_bytes());
    fl
}

fn main(startup: &Startup) -> i32 {
    let stdout = startup.args().nth(2) == Some(b"stdout");
    // Standard output is open for writing only: write locks on it.
    let kind = if stdout { F_WRLCK } else { F_RDLCK };
    let fd = if stdout {
        1
    } else {
        let fd = sys::openat(AT_FDCWD, c"/shared", O_RDONLY, 0);
        if fd < 0 {
            return 90;
        }
        fd as i32
    };
    match startup.args().nth(1) {
        Some(b"fill") => {
            let mut taken = 0u32;
            loop {
                let mut fl = flock(kind, 2 * taken as i64, 1);
                if sys::fcntl_lock(fd, F_SETLK, &mut fl) != 0 {
                    break;
                }
                taken += 1;
            }
            if taken == 0 {
                return 91;
            }
            let done = sys::openat(AT_FDCWD, c"/filled", O_WRONLY | O_CREAT, 0o644);
            if done < 0 {
                return 92;
            }
            sys::close(done as i32);
            let mut req = [0u8; 16];
            req[..8].copy_from_slice(&86_400u64.to_le_bytes());
            loop {
                sys::nanosleep(&req, None);
            }
        }
        Some(b"try") => {
            let mut probe = flock(F_WRLCK, 0, 0);
            if sys::fcntl_lock(fd, F_GETLK, &mut probe) != 0 {
                return 93;
            }
            if i16::from_le_bytes([probe[0], probe[1]]) != F_UNLCK {
                return 50;
            }
            let mut fl = flock(kind, 1, 1);
            (-sys::fcntl_lock(fd, F_SETLK, &mut fl)) as i32
        }
        _ => 94,
    }
}

keel_rt::main!(main);
