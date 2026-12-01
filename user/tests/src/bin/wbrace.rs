//! Phase 3 audit 3, H1 regression: a write-back of a file's shared pages
//! (`vm::shared_write_back`, ADR 0021) must never put into the file bytes
//! from a frame the file does not own. Keel only: the kernel test
//! (`vm.write_back_race`) first asks the next write-back of a 61-page file
//! to pause 1 s, where a timer interrupt could switch it out.
//!
//! 1. A 61-page memfd; fork.
//! 2. The parent maps it shared, fills every page with `A` and unmaps it:
//!    the last mapping, so its write-back starts, and pauses.
//! 3. The child, meanwhile, maps and unmaps the file (a second write-back,
//!    which may free the pages), then fills fresh private pages with `Z`,
//!    which is where freed frames go next.
//! 4. The parent reads the file back: every byte must be `A`.
//!
//! Exit 0, or the number of the step that failed (10 and up for a byte
//! other than `A`, 10 + the first bad page's index).
#![no_std]
#![no_main]

use keel_rt::Startup;
use keel_rt::sys::{self, PROT_READ, PROT_WRITE, Region};

const PAGE: u64 = 4096;
const PAGES: u64 = 61;

fn sleep_ms(ms: u64) {
    let mut req = [0u8; 16];
    req[8..].copy_from_slice(&(ms * 1_000_000).to_le_bytes());
    sys::nanosleep(&req, None);
}

fn main(_: &Startup) -> i32 {
    let fd = sys::memfd_create(c"wb", 0);
    if fd < 0 || sys::ftruncate(fd as i32, (PAGES * PAGE) as i64) != 0 {
        return 1;
    }
    let fd = fd as i32;
    let child = sys::fork();
    if child < 0 {
        return 2;
    }
    if child == 0 {
        // The parent's write-back is asleep by now.
        sleep_ms(100);
        let Ok(m) = Region::map_file_shared(PAGES * PAGE, PROT_READ, fd, 0) else {
            keel_rt::exit(3);
        };
        let _ = m.unmap();
        let Ok(z) = Region::map(4 * PAGES * PAGE, PROT_READ | PROT_WRITE) else {
            keel_rt::exit(4);
        };
        for i in 0..4 * PAGES {
            let _ = z.write(i * PAGE, &[b'Z'; 4096]);
        }
        // Hold the pages until the parent's write-back has run.
        sleep_ms(2000);
        keel_rt::exit(0);
    }
    let Ok(m) = Region::map_file_shared(PAGES * PAGE, PROT_READ | PROT_WRITE, fd, 0) else {
        return 5;
    };
    for i in 0..PAGES {
        if m.write(i * PAGE, &[b'A'; 4096]).is_none() {
            return 6;
        }
    }
    // The last mapping: this write-back is the one that pauses.
    if m.unmap().0 != 0 {
        return 7;
    }
    let mut status = 0;
    if sys::wait4(child as i32, &mut status, 0) != child || status != 0 {
        return 8;
    }
    let mut page = [0u8; 4096];
    for i in 0..PAGES {
        if sys::pread(fd, &mut page, i * PAGE) != PAGE as i64 {
            return 9;
        }
        if page.iter().any(|&b| b != b'A') {
            return 10 + i as i32;
        }
    }
    sys::write(1, b"wbrace: the file holds only its own bytes\n");
    0
}

keel_rt::main!(main);
