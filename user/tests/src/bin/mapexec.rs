//! Phase 4 audit, J1 regression: a file written through a shared mapping
//! holds what was stored, whether or not the writer unmapped before it
//! exited, and so can be executed. Runs under Linux (`host.mapexec`) and
//! on Keel (`exec.mapped_exit`, and the conformance scenario) and must
//! pass on both.
//!
//! mmap(2): MAP_SHARED updates "are carried through to the underlying
//! file"; munmap(2): "The region is also automatically unmapped when the
//! process is terminated".
//!
//! For each of two ways, unmapping first and then not, it copies its own
//! program (`/proc/self/exe`) into a new file in /tmp through a shared
//! mapping made by a child, which then exits; then a second child
//! executes the copy with the argument `ran`, which exits 7. Each failed
//! step exits with its own status; `mapexec ran` exits 7.
#![no_std]
#![no_main]

use core::ffi::CStr;

use keel_rt::Startup;
use keel_rt::sys::{
    self, AT_FDCWD, O_CREAT, O_EXCL, O_RDONLY, O_RDWR, PROT_READ, PROT_WRITE, Region,
};

const PAGE: u64 = 4096;

/// st_size in the stat buffer (`struct stat` on x86-64).
fn size_of(fd: i32) -> Option<u64> {
    let mut st = [0u8; 144];
    (sys::fstat(fd, &mut st) == 0)
        .then(|| u64::from_le_bytes(st[48..56].try_into().unwrap_or([0; 8])))
}

fn copy_and_run(path: &CStr, image: &Region, size: u64, unmap: bool) -> i32 {
    let fd = sys::openat(AT_FDCWD, path, O_RDWR | O_CREAT | O_EXCL, 0o755);
    if fd < 0 || sys::ftruncate(fd as i32, size as i64) != 0 {
        return 3;
    }
    let child = sys::fork();
    if child == 0 {
        let Ok(m) = Region::map_file_shared(
            size.next_multiple_of(PAGE),
            PROT_READ | PROT_WRITE,
            fd as i32,
            0,
        ) else {
            keel_rt::exit(1);
        };
        let mut page = [0u8; PAGE as usize];
        let mut at = 0;
        while at < size {
            let n = (size - at).min(PAGE) as usize;
            if image.read(at, &mut page[..n]).is_none() || m.write(at, &page[..n]).is_none() {
                keel_rt::exit(2);
            }
            at += n as u64;
        }
        if unmap {
            let _ = m.unmap();
        }
        // Without the unmap, the mapping goes with the process.
        keel_rt::exit(0);
    }
    let mut status = 0;
    if child < 0 || sys::wait4(child as i32, &mut status, 0) != child || status != 0 {
        return 4;
    }
    sys::close(fd as i32);
    let runner = sys::fork();
    if runner == 0 {
        let r = sys::execve(path, Some(&[path, c"ran"]), &[]);
        keel_rt::exit(40 + (-r) as i32);
    }
    let mut status = 0;
    if runner < 0 || sys::wait4(runner as i32, &mut status, 0) != runner {
        return 5;
    }
    // WEXITSTATUS: 7 is the copy running.
    if status != 7 << 8 {
        return 6;
    }
    if sys::unlink(path) != 0 {
        return 7;
    }
    0
}

fn main(startup: &Startup) -> i32 {
    if startup.args().nth(1) == Some(b"ran") {
        return 7;
    }
    let me = sys::openat(AT_FDCWD, c"/proc/self/exe", O_RDONLY, 0);
    let Some(size) = (me >= 0).then(|| size_of(me as i32)).flatten() else {
        return 10;
    };
    let Ok(image) = Region::map(size.next_multiple_of(PAGE), PROT_READ | PROT_WRITE) else {
        return 11;
    };
    let mut page = [0u8; PAGE as usize];
    let mut at = 0;
    while at < size {
        let n = sys::read(me as i32, &mut page);
        if n <= 0 || image.write(at, &page[..n as usize]).is_none() {
            return 12;
        }
        at += n as u64;
    }
    sys::close(me as i32);
    // Names of our own in /tmp: the PID's digits.
    let mut name = *b"/tmp/keel-mapexec-u-0000000000\0";
    let mut pid = sys::getpid() as u64;
    for at in (20..30).rev() {
        name[at] = b'0' + (pid % 10) as u8;
        pid /= 10;
    }
    for (way, unmap, base) in [(b'u', true, 20), (b'e', false, 30)] {
        name[18] = way;
        let Ok(path) = CStr::from_bytes_with_nul(&name) else {
            return 13;
        };
        let failed = copy_and_run(path, &image, size, unmap);
        if failed != 0 {
            return base + failed;
        }
    }
    sys::write(
        1,
        b"mapexec: copies written through a shared mapping run, unmapped or not\n",
    );
    0
}

keel_rt::main!(main);
