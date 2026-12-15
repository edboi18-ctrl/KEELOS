//! Review 3, finding 4: a socket handle's rights bound the socket calls
//! as they bound read(2) and write(2) (SR-1, ADR 0027). Copies of one end
//! of a socket pair are made with fewer rights (the native restrict call,
//! ADR 0040), then:
//!
//! - read-only: sendto and sendmsg are EBADF, as write is;
//! - write-only: recvfrom and recvmsg are EBADF, as read is;
//! - neither: shutdown of either direction is EBADF; a read-only copy
//!   cannot shut down writing, a write-only one reading;
//! - what each copy may do still works;
//! - a descriptor that is not a socket is ENOTSOCK whatever it was opened
//!   for, as on Linux.
//!
//! Exit 0, or the number of the check that failed. Keel only (Linux has
//! no way to restrict a descriptor's rights).
#![no_std]
#![no_main]

use keel_rt::Startup;
use keel_rt::sys::{self, AT_FDCWD, O_RDONLY};

const EBADF: i64 = -9;
const ENOTSOCK: i64 = -88;
const AF_UNIX: i32 = 1;
const SOCK_STREAM: u32 = 1;
const SHUT_RD: i32 = 0;
const SHUT_WR: i32 = 1;
const SHUT_RDWR: i32 = 2;
/// Rights bits (keel_core::handle::Rights).
const READ: u64 = 1;
const WRITE: u64 = 1 << 1;
const STAT: u64 = 1 << 4;
const DUPLICATE: u64 = 1 << 10;

fn main(_: &Startup) -> i32 {
    let mut sv = [0i32; 2];
    if sys::socketpair(AF_UNIX, SOCK_STREAM, 0, &mut sv) != 0 {
        return 1;
    }
    let ro = sys::native_restrict(sv[0], READ | STAT | DUPLICATE) as i32;
    let wo = sys::native_restrict(sv[0], WRITE | STAT | DUPLICATE) as i32;
    let none = sys::native_restrict(sv[0], STAT) as i32;
    if ro < 0 || wo < 0 || none < 0 {
        return 2;
    }
    let mut buf = [0u8; 4];
    let mut other = [0u8; 4];
    // As write and read already were.
    if sys::write(ro, b"x") != EBADF || sys::read(wo, &mut buf) != EBADF {
        return 3;
    }
    // The socket calls: refused the same way.
    let refused = [
        sys::sendto(ro, b"x", 0, None),
        sys::sendmsg(ro, &[b"x"], 0),
        sys::recvfrom(wo, &mut buf, 0x40, None),
        sys::recvmsg2(wo, &mut buf, &mut other, None, 0x40).0,
        sys::shutdown(none, SHUT_RD),
        sys::shutdown(none, SHUT_WR),
        sys::shutdown(none, SHUT_RDWR),
        sys::shutdown(ro, SHUT_WR),
        sys::shutdown(wo, SHUT_RD),
    ];
    for (i, r) in refused.into_iter().enumerate() {
        if r != EBADF {
            return 10 + i as i32;
        }
    }
    // Nothing reached the other end.
    if sys::recvfrom(sv[1], &mut buf, 0x40, None) >= 0 {
        return 20;
    }
    // What each copy may do still works.
    if sys::sendto(wo, b"y", 0, None) != 1 || sys::recvfrom(sv[1], &mut buf, 0, None) != 1 {
        return 21;
    }
    if sys::sendto(sv[1], b"z", 0, None) != 1 || sys::recvfrom(ro, &mut buf, 0, None) != 1 {
        return 22;
    }
    if sys::shutdown(ro, SHUT_RD) != 0 || sys::shutdown(wo, SHUT_WR) != 0 {
        return 23;
    }
    // Not a socket: ENOTSOCK before any right is asked for.
    let file = sys::openat(AT_FDCWD, c"/dev/null", O_RDONLY, 0) as i32;
    if file < 0 {
        return 24;
    }
    if sys::sendto(file, b"x", 0, None) != ENOTSOCK || sys::shutdown(file, SHUT_RD) != ENOTSOCK {
        return 25;
    }
    sys::write(1, b"sockrights: socket calls need the handle's rights\n");
    0
}

keel_rt::main!(main);
