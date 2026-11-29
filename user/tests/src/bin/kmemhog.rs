//! Phase 3 audit E1 regression (ADR 0048): fills the kernel memory a
//! compartment's programs can grow, in a compartment with a small memory
//! limit. Keel only (it never ends by itself).
//!
//! `kmemhog MODE CHILDREN` forks CHILDREN children, then writes `/go`,
//! which each waits for before it starts (so no child can fill the budget
//! before its siblings are forked). Each fills one kind of
//! object, MODE, until the kernel refuses (ENOMEM, or EMFILE when its
//! descriptors run out), so each kind is tested on its own:
//! - `stream1`, `stream4k`: Unix stream socket pairs, written 1 byte at a
//!   time (each a queued part) or 4096 at a time;
//! - `pipe`: pipes, written full;
//! - `dgram`: datagram socket pairs, each queued full;
//! - `epoll`: epoll registrations, of pipes it makes for them;
//! - `maps`: single-page mappings, alternately readable and not, so no two
//!   merge, each a VMA of its own;
//! - `procs`: forked processes, each sleeping;
//! - `threads`: threads that sleep;
//! - `churn`: stream socket pairs made and closed, 20,000 times, none
//!   left alive (Phase 3 audit 2, G1);
//! - `pty`: pty pairs, opened from `/dev/ptmx`;
//! - `locks`: one-byte POSIX write locks at even offsets, so none merge,
//!   1000 on each of up to 300 memfds (Phase 3 audit 2, G2);
//! - `cmdline`: `/proc/self/cmdline` opened and held, run with long
//!   arguments (Phase 3 audit 2, G3).
//!
//! Then it leaves a ring behind: a socket sent over itself and closed,
//! which nothing but the kernel's purge of ended compartments can free.
//! It writes `/done-N` and sleeps. When every child has, the parent writes
//! `/full` and sleeps. Exit 90 and up on a setup error.
#![no_std]
#![no_main]

use keel_rt::Startup;
use keel_rt::sys::{self, AT_FDCWD, O_CREAT, O_WRONLY};

const AF_UNIX: i32 = 1;
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_NONBLOCK: u32 = 0o4000;
const O_NONBLOCK: u64 = 0o4000;
const EAGAIN: i64 = -11;
const EPOLL_CTL_ADD: i32 = 1;
const F_SETLK: u32 = 6;

fn sleep_forever() -> ! {
    let mut req = [0u8; 16];
    req[..8].copy_from_slice(&86_400u64.to_le_bytes());
    loop {
        sys::nanosleep(&req, None);
    }
}

fn touch(name: &[u8]) {
    let mut path = [0u8; 32];
    path[..name.len()].copy_from_slice(name);
    let Ok(c) = core::ffi::CStr::from_bytes_until_nul(&path) else {
        return;
    };
    let fd = sys::openat(AT_FDCWD, c, O_WRONLY | O_CREAT, 0o644);
    if fd >= 0 {
        sys::close(fd as i32);
    }
}

/// Writes `chunk` to `fd` until it would block or is refused; true if it
/// was refused for memory (or anything but a full buffer).
fn fill(fd: i32, chunk: &[u8]) -> bool {
    loop {
        let n = sys::write(fd, chunk);
        if n == EAGAIN {
            return false;
        }
        if n <= 0 {
            return true;
        }
    }
}

/// Fills one kind of object until the kernel refuses to make or fill
/// another: `make` makes one (its descriptors), `fill_it` fills it.
fn exhaust(mut make: impl FnMut() -> Option<[i32; 2]>, mut fill_it: impl FnMut([i32; 2]) -> bool) {
    while let Some(fds) = make() {
        if fill_it(fds) {
            return;
        }
    }
}

fn socketpair(ty: u32) -> Option<[i32; 2]> {
    let mut sv = [0i32; 2];
    (sys::socketpair(AF_UNIX, ty | SOCK_NONBLOCK, 0, &mut sv) == 0).then_some(sv)
}

/// Waits, polling, until `name` exists.
fn wait_for(name: &core::ffi::CStr) {
    loop {
        let fd = sys::openat(AT_FDCWD, name, sys::O_RDONLY, 0);
        if fd >= 0 {
            sys::close(fd as i32);
            return;
        }
        let mut req = [0u8; 16];
        req[8..].copy_from_slice(&10_000_000u64.to_le_bytes());
        sys::nanosleep(&req, None);
    }
}

fn child(mode: &[u8], index: u8) -> ! {
    static PAGE: [u8; 4096] = [0x5a; 4096];
    // Not before every sibling is forked: the first children could
    // otherwise fill the budget before the parent forks the last, whose
    // fork is then ENOMEM (seen in the `threads` mode under KVM).
    wait_for(c"/go");
    let pipe = || {
        let mut p = [0i32; 2];
        (sys::pipe2(&mut p, Some(O_NONBLOCK)) == 0).then_some(p)
    };
    match mode {
        b"stream1" => exhaust(|| socketpair(SOCK_STREAM), |sv| fill(sv[0], &PAGE[..1])),
        b"stream4k" => exhaust(|| socketpair(SOCK_STREAM), |sv| fill(sv[0], &PAGE)),
        b"pipe" => exhaust(pipe, |p| fill(p[1], &PAGE)),
        b"dgram" => exhaust(|| socketpair(SOCK_DGRAM), |sv| fill(sv[0], &PAGE[..100])),
        b"maps" => {
            let mut i = 0u64;
            loop {
                let prot = if i.is_multiple_of(2) {
                    sys::PROT_READ
                } else {
                    0
                };
                if sys::mmap_keep(0, 4096, prot) < 0 {
                    break;
                }
                i += 1;
            }
        }
        b"procs" => loop {
            let pid = sys::fork();
            if pid == 0 {
                sleep_forever();
            }
            if pid < 0 {
                break;
            }
        },
        b"threads" => while sys::spawn_sleeping_thread() > 0 {},
        b"churn" => {
            for _ in 0..20_000u32 {
                let Some(sv) = socketpair(SOCK_STREAM) else {
                    break;
                };
                sys::close(sv[0]);
                sys::close(sv[1]);
            }
        }
        b"locks" => {
            'files: for _ in 0..300 {
                let fd = sys::memfd_create(c"m", 0);
                if fd < 0 {
                    break;
                }
                for j in 0..1000i64 {
                    // struct flock: l_type F_WRLCK (1), l_whence SEEK_SET,
                    // l_start, l_len 1 (Linux v6.12
                    // `include/uapi/asm-generic/fcntl.h`).
                    let mut fl = [0u8; 32];
                    fl[0..2].copy_from_slice(&1i16.to_le_bytes());
                    fl[8..16].copy_from_slice(&(2 * j).to_le_bytes());
                    fl[16..24].copy_from_slice(&1i64.to_le_bytes());
                    if sys::fcntl_lock(fd as i32, F_SETLK, &mut fl) != 0 {
                        break 'files;
                    }
                }
            }
        }
        // Run with long arguments (the harness gives two of 120,000
        // bytes), so each snapshot is about 240 KB (Phase 3 audit 2, G3).
        b"cmdline" => while sys::openat(AT_FDCWD, c"/proc/self/cmdline", sys::O_RDONLY, 0) >= 0 {},
        b"pty" => while sys::openat(AT_FDCWD, c"/dev/ptmx", sys::O_RDWR, 0) >= 0 {},
        _ => {
            // Epoll: 500 pipes (1000 descriptors) registered in as many
            // instances as it can make.
            for _ in 0..500 {
                if pipe().is_none() {
                    break;
                }
            }
            'instances: loop {
                let ep = sys::epoll_create1(Some(0), 0);
                if ep < 0 {
                    break;
                }
                for fd in 3..1024 {
                    let mut ev = [0u8; 12];
                    ev[..4].copy_from_slice(&1u32.to_le_bytes());
                    if sys::epoll_ctl(ep as i32, EPOLL_CTL_ADD, fd, Some(&ev)) == -12 {
                        break 'instances;
                    }
                }
            }
        }
    }
    // A ring: a socket sent over its own pair, then both closed. Done
    // with descriptors to spare: close a few first.
    for fd in 3..13 {
        sys::close(fd);
    }
    if let Some(sv) = socketpair(SOCK_STREAM) {
        let mut control = [0u8; 24];
        control[..8].copy_from_slice(&20u64.to_le_bytes()); // cmsg_len
        control[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
        control[12..16].copy_from_slice(&1i32.to_le_bytes()); // SCM_RIGHTS
        control[16..20].copy_from_slice(&sv[1].to_le_bytes());
        sys::sendmsg_full(sv[0], None, &[b"ring"], Some(&control), 0);
        sys::close(sv[0]);
        sys::close(sv[1]);
    }
    let mut name = *b"/done-0\0";
    name[6] = b'0' + index;
    touch(&name);
    sleep_forever()
}

fn main(startup: &Startup) -> i32 {
    let (Some(mode), Some(n)) = (
        startup.args().nth(1),
        startup.args().nth(2).and_then(|a| a.first().copied()),
    ) else {
        return 90;
    };
    let children = n.wrapping_sub(b'0');
    if children == 0 || children > 9 {
        return 91;
    }
    for i in 0..children {
        let pid = sys::fork();
        if pid == 0 {
            child(mode, i);
        }
        if pid < 0 {
            return 92;
        }
    }
    touch(b"/go\0");
    // Wait for every child's file, polling: nothing here may sleep long
    // enough to look hung, and every wait is ended by the kernel's kill.
    let mut name = *b"/done-0\0";
    for i in 0..children {
        name[6] = b'0' + i;
        let Ok(c) = core::ffi::CStr::from_bytes_until_nul(&name) else {
            return 93;
        };
        wait_for(c);
    }
    touch(b"/full\0");
    sleep_forever()
}

keel_rt::main!(main);
