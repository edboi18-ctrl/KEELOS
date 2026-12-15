//! Review 3, finding 2: page-cache frames must not outlive every mapping
//! that pays for them. The kernel puts a 2 MiB file at `/big` in a
//! compartment with a small memory limit and runs this:
//!
//! 1. It keeps the file's first page mapped (so the file stays mapped),
//!    then maps, reads and unmaps each of pages 1 to 255 in turn. Each is
//!    charged while mapped and uncharged on unmap; before the fix each
//!    also stayed in the cache, charged to no one. Then it writes `/a`
//!    and waits for `/b-go`.
//! 2. It forks children, one at a time, each of which maps pages 256 to
//!    511 and reads them until the compartment's memory limit ends it.
//!    Before the fix the page each fault failed to charge stayed cached,
//!    and so did every page the child had mapped, as this process still
//!    maps the file. Then it writes `/b` and waits for `/c-go`.
//! 3. It fills its memory limit itself, without a fault in its own code:
//!    read(2) of the file into fresh anonymous memory until the read is
//!    EFAULT (the kernel's copy was refused at the limit). Then it maps
//!    pages 384 to 511 and asks write(2) to send a byte from each into a
//!    pipe: each is EFAULT, the process lives on, and the file stays
//!    mapped. Before the fix each refused fault left its frame cached.
//!    Then it writes `/c` and waits for `/stop`.
//!
//! The kernel counts the cached pages at each step. Exit 0, or the
//! number of the step that failed. Keel only.
#![no_std]
#![no_main]

use core::ffi::CStr;

use keel_rt::Startup;
use keel_rt::sys::{self, AT_FDCWD, O_CREAT, O_RDONLY, O_WRONLY, PROT_READ, PROT_WRITE, Region};

const PAGE: u64 = 4096;
const EFAULT: i64 = -14;
const CHILDREN: usize = 8;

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

fn touch(path: &CStr) -> bool {
    let fd = sys::openat(AT_FDCWD, path, O_WRONLY | O_CREAT, 0o644);
    if fd >= 0 {
        sys::close(fd as i32);
    }
    fd >= 0
}

fn main(_: &Startup) -> i32 {
    let fd = sys::open(c"/big", O_RDONLY, 0);
    if fd < 0 {
        return 1;
    }
    let fd = fd as i32;
    let mut byte = [0u8; 1];
    // The first page, kept mapped throughout.
    let Ok(keep) = Region::map_file_private(PAGE, PROT_READ, fd, 0) else {
        return 2;
    };
    if keep.read(0, &mut byte).is_none() {
        return 3;
    }
    // 1. Map, read, unmap.
    for page in 1..256 {
        let Ok(r) = Region::map_file_private(PAGE, PROT_READ, fd, page * PAGE) else {
            return 4;
        };
        if r.read(0, &mut byte).is_none() {
            return 5;
        }
        let (unmapped, _) = r.unmap();
        if unmapped != 0 {
            return 6;
        }
    }
    if !touch(c"/a") || !wait_for(c"/b-go") {
        return 7;
    }
    // 2. Children that read past the memory limit.
    for _ in 0..CHILDREN {
        let child = sys::fork();
        if child == 0 {
            if let Ok(r) = Region::map_file_private(256 * PAGE, PROT_READ, fd, 256 * PAGE) {
                for page in 0..256 {
                    let _ = r.read(page * PAGE, &mut byte);
                }
            }
            // Not reached when the limit ends it.
            keel_rt::exit(0);
        }
        if child < 0 {
            return 8;
        }
        let mut status = 0;
        if sys::wait4(child as i32, &mut status, 0) != child {
            return 9;
        }
    }
    if !touch(c"/b") || !wait_for(c"/c-go") {
        return 10;
    }
    // 3. At the limit, faults refused inside system calls.
    let mut pipe = [0i32; 2];
    if sys::pipe2(&mut pipe, None) != 0 {
        return 11;
    }
    let Ok(fill) = Region::map(512 * PAGE, PROT_READ | PROT_WRITE) else {
        return 12;
    };
    let mut full = false;
    for page in 0..512 {
        match fill.read_from(fd, page * PAGE, PAGE) {
            EFAULT => {
                full = true;
                break;
            }
            n if n < 0 => return 13,
            _ => {}
        }
    }
    if !full {
        return 14;
    }
    let Ok(more) = Region::map_file_private(128 * PAGE, PROT_READ, fd, 384 * PAGE) else {
        return 15;
    };
    for page in 0..128 {
        if more.write_to(pipe[1], page * PAGE, 1) != EFAULT {
            return 16;
        }
    }
    if !touch(c"/c") {
        return 17;
    }
    wait_for(c"/stop");
    let _ = keep.unmap();
    0
}

keel_rt::main!(main);
