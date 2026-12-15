//! Review 3, finding 1: a pty's node must open only its own pair, never
//! whichever pair later has the same index. The kernel runs it in two
//! compartments, each granted /dev/ptmx:
//!
//! - `ptykeep keep` (compartment A): opens /dev/ptmx, renames its
//!   `/dev/pts/<n>` to `/keep` and closes the master, so the pair ends and
//!   index n is free while A keeps a node that says "pty n". It writes n
//!   to `/kept` and waits for `/go`.
//! - `ptykeep victim` (compartment B): opens /dev/ptmx (the lowest free
//!   index, so n again), unlocks it and writes a line to its master, as a
//!   program typing a password would. It writes n to `/victim` and waits
//!   for `/done`.
//! - Told to go, A opens `/keep`. It must fail with EIO, as for a pair
//!   that is gone; if it opens, A reads what B's master wrote.
//!
//! - `ptykeep lockcons` (a compartment whose standard output is the
//!   console, shared with the whole system): reading the console's locked
//!   settings works, but locking them (TIOCSLCKTRMIOS) is EPERM: that
//!   binds everyone who uses the console (review 3, finding 6). It sets
//!   back what it read, so a kernel without the check changes nothing.
//!
//! Exit 0, or the number of the check that failed. Keel only.
#![no_std]
#![no_main]

use core::ffi::CStr;

use keel_rt::Startup;
use keel_rt::sys::{self, AT_FDCWD, O_CREAT, O_RDONLY, O_RDWR, O_WRONLY};

const EIO: i64 = -5;
const EPERM: i64 = -1;
const TIOCGLCKTRMIOS: u64 = 0x5456;
const TIOCSLCKTRMIOS: u64 = 0x5457;
const O_NOCTTY: u64 = 0o400;
const O_NONBLOCK: u64 = 0o4000;
const TIOCGPTN: u64 = 0x8004_5430;
const TIOCSPTLCK: u64 = 0x4004_5431;

fn exists(path: &CStr) -> bool {
    let fd = sys::openat(AT_FDCWD, path, O_RDONLY, 0);
    if fd >= 0 {
        sys::close(fd as i32);
    }
    fd >= 0
}

fn sleep_ms(ms: u64) {
    let mut req = [0u8; 16];
    req[8..].copy_from_slice(&(ms * 1_000_000).to_le_bytes());
    sys::nanosleep(&req, None);
}

/// Waits for `path`, or gives up when the kernel writes `/stop`.
fn wait_for(path: &CStr) -> bool {
    loop {
        if exists(path) {
            return true;
        }
        if exists(c"/stop") {
            return false;
        }
        sleep_ms(10);
    }
}

/// Writes `n` in decimal to `path`.
fn put_number(path: &CStr, n: i32) -> bool {
    let fd = sys::openat(AT_FDCWD, path, O_WRONLY | O_CREAT, 0o644);
    if fd < 0 {
        return false;
    }
    let mut digits = [0u8; 12];
    let mut at = digits.len();
    let mut v = n.unsigned_abs();
    loop {
        at -= 1;
        digits[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let ok = sys::write(fd as i32, &digits[at..]) == (digits.len() - at) as i64;
    sys::close(fd as i32);
    ok
}

fn int_ioctl(fd: i32, request: u64) -> Option<i32> {
    let mut b = [0u8; 64];
    (sys::ioctl(fd, request, &mut b) == 0).then(|| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn set_int(fd: i32, request: u64, v: i32) -> i64 {
    let mut b = [0u8; 64];
    b[..4].copy_from_slice(&v.to_le_bytes());
    sys::ioctl(fd, request, &mut b)
}

/// `/dev/pts/<n>`.
fn pts_path(n: i32, out: &mut [u8; 32]) -> &CStr {
    let prefix = b"/dev/pts/";
    out[..prefix.len()].copy_from_slice(prefix);
    let mut digits = [0u8; 12];
    let mut at = digits.len();
    let mut v = n.unsigned_abs();
    loop {
        at -= 1;
        digits[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let len = digits.len() - at;
    out[prefix.len()..prefix.len() + len].copy_from_slice(&digits[at..]);
    out[prefix.len() + len] = 0;
    CStr::from_bytes_until_nul(&out[..]).unwrap_or(c"/dev/pts/")
}

fn say(text: &[u8]) {
    sys::write(1, text);
}

fn keep() -> i32 {
    let m = sys::open(c"/dev/ptmx", O_RDWR | O_NOCTTY, 0);
    if m < 0 {
        return 1;
    }
    let m = m as i32;
    let Some(n) = int_ioctl(m, TIOCGPTN) else {
        return 2;
    };
    let mut path = [0u8; 32];
    if sys::rename(pts_path(n, &mut path), c"/keep") != 0 {
        return 3;
    }
    // The pair ends; index n is free; /keep stays.
    sys::close(m);
    if !put_number(c"/kept", n) {
        return 4;
    }
    if !wait_for(c"/go") {
        return 5;
    }
    let s = sys::open(c"/keep", O_RDWR | O_NOCTTY | O_NONBLOCK, 0);
    if s == EIO {
        say(b"ptykeep: the kept node opens nothing (EIO)\n");
        return 0;
    }
    if s < 0 {
        return 6;
    }
    let mut buf = [0u8; 64];
    let got = sys::read(s as i32, &mut buf);
    if got > 0 && buf[..got as usize].starts_with(b"secret") {
        say(b"ptykeep: the kept node opened the other compartment's pty and read its input\n");
        return 10;
    }
    say(b"ptykeep: the kept node opened the other compartment's pty\n");
    11
}

fn victim() -> i32 {
    let m = sys::open(c"/dev/ptmx", O_RDWR | O_NOCTTY, 0);
    if m < 0 {
        return 21;
    }
    let m = m as i32;
    let Some(n) = int_ioctl(m, TIOCGPTN) else {
        return 22;
    };
    if set_int(m, TIOCSPTLCK, 0) != 0 {
        return 23;
    }
    // Its own slave works: the pair is in use.
    let mut path = [0u8; 32];
    let s = sys::open(pts_path(n, &mut path), O_RDWR | O_NOCTTY | O_NONBLOCK, 0);
    if s < 0 {
        return 24;
    }
    // What a program at a password prompt is typed: the slave's input.
    if sys::write(m, b"secret\n") != 7 {
        return 25;
    }
    if !put_number(c"/victim", n) {
        return 26;
    }
    wait_for(c"/done");
    sys::close(s as i32);
    sys::close(m);
    0
}

fn main(startup: &Startup) -> i32 {
    match startup.args().nth(1) {
        Some(b"keep") => keep(),
        Some(b"victim") => victim(),
        Some(b"lockcons") => {
            let mut locked = [0u8; 64];
            if sys::ioctl(1, TIOCGLCKTRMIOS, &mut locked) != 0 {
                return 31;
            }
            match sys::ioctl(1, TIOCSLCKTRMIOS, &mut locked) {
                EPERM => 0,
                r => {
                    say(b"ptykeep: a compartment locked the console's settings\n");
                    32 + (r != 0) as i32
                }
            }
        }
        _ => 90,
    }
}

keel_rt::main!(main);
