# Phase 3 security audit, fourth pass

Audit date: 2026-12-01. Commit audited: `962fbfe` (`main`, which merges
the fixes for the third pass, PR #15).

**Verdict: clear to start Phase 4, as far as this audit goes.** For the
first time in four passes, no finding blocks:

- **H1 is fixed.** The write-back now checks, reads and removes each
  page in one hold of the cache's lock, and a fault takes its reference
  under the same lock. I went through every place `keel-hal` reads or
  writes a frame's contents and found no other where it holds neither
  the cache's lock nor a reference of its own.
- **H2 and H3 are fixed** for the cases the third pass measured.

Three findings remain. Each is a gap in an earlier fix. None lets a
compartment read or write memory that is not its own, and none takes
memory without a bound, which is the bar the earlier passes used for
"blocks". Fix them as the first work of Phase 4:

- **J1 (fix):** a process that exits without unmapping skips the
  write-back. The pages it had mapped stay cached, charged to no one,
  and the file's own bytes stay old. A program copied through a shared
  mapping this way cannot be executed (ENOEXEC), though read(2) shows
  it whole. On Linux it runs.
- **J2 (fix):** H3's cap of 4,096 lock records a file counts every
  compartment's records together. One compartment can fill it on a file
  of a shared read-only image, and another's lock on that file is then
  ENOLCK.
- **J3 (fix):** a launch with a lower tmpfs limit shrinks its tree's
  reservation below what the tree already holds. So the reserved quotas
  can again add up to more than the tmpfs has.

Three things outside this audit still stand between Phase 3 and "done".
They are the owner's:

- **The nightly fuzzing gate.** The last scheduled security run
  (46432650622, on `6e39b31`) failed one fuzzing shard. `a002367` says it
  was a race in the fuzzer's own check and changes the check. No
  security run has passed on `962fbfe` yet.
- **Security acceptance P3 item 5,** "an independent review of the
  compartment code, needs a reviewer" (ADR 0047).
- **xtask still marks phase 3 in progress** (`complete: false`,
  `xtask/src/qemu.rs`).

This file is a work list in the same form as the earlier audits.

## What was run (QEMU 8.2.2, TCG, no KVM, 4 host cores)

- `cargo test --locked --offline`: passed.
- `cargo xtask audit --offline`: passed.
- `cargo xtask test --timeout 2400`: phases 0, 1 (every scenario) and 2
  passed. Phase 3 main: 65/65, with the new `vm.write_back_race` and
  `compartment.private_tree_quota`.
- Phase 3's scenarios, in the same run:
  - busybox_testsuite passed. BusyBox 1.37.0's suite: 896 pass, 27 fail,
    12 skipped, 1 untested, in 1627 s. Every test that
    `fixtures/busybox/keel-expected.txt` lists passed; the counts are the
    same as in the earlier passes.
  - conformance passed: all 42 programs match Linux.
  - The release checks passed (`sr21.release_kernel`,
    `sr21.release_ignores_options`).
- `--phase 3 --scenario escape`: 9/9.
- CI: run 46549905506 on `main` at `962fbfe` passed.
- Probes for J1, J2 and J3 in a scratch worktree. Nothing in the
  repository was changed. Their code is at the end of this file.
- Two checks on the Linux 6.18 host, for what Linux does in J1 and J2.

Not run: the eight-hour fuzz gate, anything under KVM or on hardware,
`cargo xtask dist`.

## The third pass's findings, re-checked

| Finding | Fix | Checked |
| --- | --- | --- |
| H1, write-back reads freed frames | `shared_write_back` passes each page to the caller inside the filesystem's lock; `take` checks the entry, that only the cache holds the frame, reads it and removes it in one hold of the cache's lock. `shared_frame` retains for the fault under that lock. read(2), write(2) and the fault's file read touch the cache inside the filesystem's lock. | `vm.write_back_race` passes (the third pass's probe, with a selftest-only pause). Lock order is filesystem, then cache, everywhere. See J1 for the case the write-back skips. |
| H2, a fresh quota each launch | A tree's quota and reservation are kept by its root's inode (`TREES`) until the root is freed | `compartment.private_tree_quota` passes. Inode numbers are never reused (`next_ino` only grows), so an entry cannot name a later directory. See J3 for a launch that lowers the limit. |
| H3, lock list under a global lock | At most 4,096 records a file, ENOLCK beyond | Host test passes. See J2 for what "a file" means across compartments. |
| The fuzzer's "empty" check | Waits for no process and nothing charged | Read only. A real leak still fails at the limit. |

The twelve modes of `compartment.kernel_memory` on clean `main`, each in
a compartment of 2048 frames (8 MiB). All signalled full, kept the
shared tmpfs at +0 bytes with the system tree writable, and gave
everything back:

| Mode | Budget used | Frames lost |
| --- | --- | --- |
| `stream1` | 1788 | 766 |
| `stream4k` | 1787 | 1607 |
| `pipe` | 1967 | 1952 |
| `dgram` | 1787 | 716 |
| `epoll` | 2048 | 1745 |
| `maps` | 2048 | 1991 |
| `procs` | 2015 | 1788 |
| `threads` | 2041 | 2000 |
| `pty` | 1063 | 171 |
| `churn` | 188 | 170 |
| `locks` | 1736 | 668 |
| `cmdline` | 1417 | 1174 |

## J1 (fix): a process that exits without unmapping skips the write-back

**Where.** `kernel/hal/src/vm.rs`, `Drop for AddressSpace` (line 999):

1. It first reports that the space no longer maps its files
   (`report_objects`, line 1010). If it was the last to map a file, that
   runs the write-back.
2. Only afterwards does it free its pages (`clear_user_half`, line
   1021), which drops its page tables' references to the shared frames.

So during step 1 each page the dying space had mapped still has two
references: the cache's and that space's. The write-back's `take`
(line 272) skips any page with more than the cache's own reference, as
"a mapping holds it". Then step 2 drops the second reference, and no
one comes back for the page.

`munmap` does it in the other order (`unmap`, line 595: pages first,
then the report), which is why the existing tests pass. Process exit and
`execve` both end in the `Drop`.

**Measured.**

*What stays cached.* A `mapexit` mode of kmemhog, in the
`compartment.kernel_memory` harness (4 children, 2048 frames):
- Each child makes a 16 MiB file. For each 1 MiB window, a grandchild
  maps it shared, stores to every page, and exits.
- With an unmap before the exit (`mapunmap`): 0 pages left cached.
- Without (`mapexit`): 1,024 pages left cached with every mapping
  process gone, charged to no one. That is the last window of each of
  the four files. A later exit's write-back does pick up the earlier
  windows, whose pages by then have only the cache's reference.
- The compartment's budget read 188 of 2048 frames in both.

*What the file holds.* A `mapexec` program:
- A child copies `/test/nap` into a new file through a shared mapping
  and exits. The parent reads the file, then executes it.
- With an unmap before the exit: the copy runs (exit 0).
- Without: read(2) shows the ELF header, and `execve` is ENOEXEC. Two
  pages stay cached.
- On the Linux 6.18 host the same steps (Python, with `/bin/true`) run
  the copy.

**Why exec differs from read.** read(2) and page faults lay the cached
pages over the file's bytes (`shared_read`). These read the file's own
bytes with no overlay (`fs.contents`):
- `execve` and its script check (`kernel/linux-abi/src/syscall.rs:911`);
- the dynamic linker's load (`exec.rs:168`);
- `compartment_spawn` (`native.rs:374`);
- copy-up, which gives the copy the same bytes under a new inode
  (`Fs::copy_up`, `kernel/core/src/vfs.rs`).

**Consequence.**
- **Memory.** Each file keeps the pages its last mapper had at exit,
  charged to no one, until the file is mapped and unmapped again,
  shrinks or goes. Over many files that is up to all of a compartment's
  file data, so up to its tmpfs quota again, outside its memory limit.
  That is G7, still open for exit. Bounded, so it does not block.
- **Two views of one file.** What read(2) returns and what the kernel
  executes differ for as long as the pages stay. Nothing checks a
  program by reading it yet, but SR-30's hashes are Phase 4 work.
- **Phase 4.** wineserver shares memory with its clients through
  files mapped shared (`user/tests/src/bin/sharemap.rs`), and few
  programs unmap before they exit. So under Wine this is the usual
  case, not a corner.
- **Frozen images** (by reading, not run). A tree can be frozen once
  nothing maps or opens its files, with such pages still cached. A later
  write-back of one takes the page out of the cache and then fails to
  write it (the file is read-only), so the file's contents change back
  to the old bytes for every compartment that shares the image.

**Change.**
- In `Drop for AddressSpace`, free the space's pages before reporting
  that it no longer maps its files, as `unmap` does. Then nothing is
  cached for a file that nothing maps.
- In the write-back, if the write into the file fails, put the page
  back. Today the page is already out of the cache, so its bytes are
  lost.
- Regression tests: the `mapexit` mode (no page left cached), and
  `mapexec` (the copy runs), which also belongs in the conformance
  programs since Linux passes it.

**Done when.** After a process exits with a shared mapping in place, no
page of the file is cached and `execve` of a file written that way
works.

## J2 (fix): the lock cap of a shared image file is shared by every compartment

**Where.**
- `kernel/core/src/lock.rs:27` and `:200`: a file holds at most
  `FILE_RECORD_LIMIT` (4,096) records "over all owners".
- `kernel/linux-abi/src/fscalls.rs`, `record_lock`: the table is keyed
  by the file's inode alone.
- ADR 0046: a file of a read-only image is one node in every private
  tree laid over that image, until a tree changes it.

So two compartments over the same image lock the same list.

**Measured.** Two compartments, A and B, each over the same image, which
holds one file. A `lockshare` program opens it read-only:
- B alone: a read lock on one byte is taken, and `F_GETLK` reports no
  lock.
- A takes one-byte read locks at even offsets until refused: 4,096. Its
  budget: 164 frames, 623,748 bytes of kernel memory.
- B, while A holds them: the same read lock is ENOLCK (37). `F_GETLK`
  for a write lock reports a read lock.
- After A ends: B's lock is taken again.
- On the Linux 6.18 host, with 5,000 read locks held by another
  process, the read lock is taken.

**Consequence.**
- One compartment, within its limits and for 512 KiB of its budget
  (4,096 records at 128 bytes), makes another's lock calls fail on any
  file of an image they share. Read locks never conflict, so before
  H3's cap there was no such effect.
- `F_GETLK` also shows B that some other compartment holds a lock, and
  where (its PID is hidden: ADR 0023). Two compartments that share an
  image can signal each other through that.
- Narrow in practice: it needs a program that locks files of its
  read-only image.

**Change.** For a frozen node, key the lock list by compartment as well
as inode. Nothing is lost: no compartment can hold a write lock on a
frozen file (opening it for writing copies it up first), and read locks
never conflict. Each compartment then has its own list and its own cap,
and `F_GETLK` shows only its own locks.

**Done when.** The probe's B takes its lock while A holds 4,096.

## J3 (fix): a launch with a lower limit shrinks the reservation below what the tree holds

**Where.** `kernel/linux-abi/src/compartment.rs:64–75`, `tree_quota`:
when a tree already has a quota, the new launch's limits replace both
its limit (`set_limit`) and its reservation (`Share::resize`,
`kernel/core/src/compartment.rs:357`). Neither looks at what the quota
already holds.

**Measured** (kernel-side, in the scratch boot):
1. A first compartment over a tree with a 64 MiB quota writes
   67,104,768 bytes. Reserved: 64 MiB.
2. A second compartment over the same tree with a 1 MiB quota is made.
   The tree's quota: 67,104,768 used of a 1,048,576 limit. Reserved:
   1 MiB.
3. A compartment over another tree with a 223 MiB quota is then made.
   Reserved: 224 MiB, all that compartments may reserve.

So 224 MiB is promised while the first tree holds 63 MiB more than its
share. The tmpfs had 70,455,194 of 268,435,456 bytes in use, which
leaves about 189 MiB for a quota of 223 MiB and nothing for the system
tree's 32 MiB (by arithmetic; not driven that far).

**Consequence.** ADR 0050's guarantee, "each compartment can always fill
its own quota, whatever the others hold, and the system tree always has
its share", fails after such a launch. It takes the user launching a
manifest of the same name with a lower `tmpfs_mb` (a private tree is
`/var/keel/` and the manifest's name), so an update that lowers a quota
is enough.

**Change.** Never reserve less than the tree holds: reserve the larger
of the new limit and the quota's use. Or refuse the launch (ENOSPC)
while the tree holds more than the new limit.

**Done when.** After step 2 the reservation is at least what the tree
holds, or step 2 is refused.

## Notes (no change needed now)

- **For the owner: private trees keep their reservation while idle.**
  Since H2's fix a private tree's quota stays reserved for as long as
  the tree exists. With the default quota (64 MiB) and 224 MiB to
  reserve, three private-root programs fit in total, not three at once.
  A fourth manifest is ENOSPC at launch until a tree under `/var/keel`
  is removed or the quotas are lowered. That is ADR 0050's strict
  reservation working as decided, but it will be met early in Phase 4.
- **`shared_frame`'s lost race** (`vm.rs`, the "another fault may have
  made it" branch) drops the cache's lock before it retains the cached
  frame, then looks the page up again. If the page left the cache in
  between, the fault fails although the mapping is valid. Retaining
  under the first hold removes the window. I found no way to reach it
  that matters.
- **Executing a file while a shared mapping still changes it** gets the
  file's own bytes, without the mapping's stores, for the reason in J1.
  J1's fix does not change that; reading through the overlay would.

## Checked and found correct in this pass

- **Frame references in `hal::vm`.** `keel-hal` copies a frame's
  contents in seven places, all in `vm.rs` (lines 169, 178, 229, 276,
  343, 754 and 802). Each is inside the cache's lock, or on a frame the
  caller has just allocated or holds through its own page table. By
  function:
  - `each_shared_page`, `shared_truncate` and the write-back's `take`
    use the frame inside the cache's lock;
  - `shared_frame` returns a frame already retained for the caller, and
    `map_shared` gives that reference back on every failure;
  - `duplicate` retains each frame while the parent's lock is held, so
    the parent's mapping keeps it alive;
  - copy-on-write, `protect` and `unmap_pages` act on frames their own
    page tables hold, inside the address-space lock.
- **Lock order.** Address space, then filesystem, then cache. The
  object hook runs after the address-space lock is dropped. The free
  hook (`node_freed`) takes only the cache's and the tree table's locks,
  and `tree_quota` holds no filesystem lock.
- **`Share::resize`** changes nothing when either part does not fit.
- **The lock cap** refuses only a change that adds a record, and a
  refusal changes nothing.
- **The test hook** for the write-back pause exists only with the
  `test-hooks` feature, which only `selftest` enables;
  `sr21.release_kernel` still passes.

## Not read

- The bodies of `socket.rs`, `epoll.rs`, `tty.rs`, `procfs.rs` and
  `fscalls.rs` beyond the paths the four passes followed.
- `core/acpi.rs`, `cpuvuln.rs`, `crypto.rs`, `keyboard.rs`.
- The APIC and PS/2 drivers.
- `selftest.rs` beyond the tests used.
- The `user/` programs other than kmemhog, keel-launch's launch path
  and keel-rt's thread helper.
- A clean result above says nothing about those. The verdict covers the
  kernel's privileged layer, the compartment and memory accounting, and
  the fixes of all four passes.

## Probes for J1, J2 and J3

**J1, what stays cached.** An arm of `child()` in
`user/tests/src/bin/kmemhog.rs`; the harness prints
`keel_hal::vm::shared_pages()` once `/full` exists:

```rust
b"mapexit" | b"mapunmap" => {
    let mut name = *b"/m-0\0";
    name[3] = b'0' + index;
    let path = core::ffi::CStr::from_bytes_until_nul(&name).unwrap_or(c"/m-x");
    let fd = sys::openat(AT_FDCWD, path, O_CREAT | sys::O_RDWR, 0o644);
    if fd >= 0 && sys::ftruncate(fd as i32, 16 << 20) == 0 {
        for window in 0..16u64 {
            let pid = sys::fork();
            if pid == 0 {
                if let Ok(m) = sys::Region::map_file_shared(
                    1 << 20, sys::PROT_READ | sys::PROT_WRITE, fd as i32, window << 20,
                ) {
                    for i in 0..256u64 { m.write(i * 4096, b"S"); }
                    if mode == b"mapunmap" { let _ = m.unmap(); }
                }
                keel_rt::exit(0);
            }
            if pid < 0 { break; }
            let mut status = 0;
            sys::wait4(pid as i32, &mut status, 0);
        }
    }
}
```

**J1, what the file holds.** A program run with `run_test_program`
(`mapexec exit` or `mapexec unmap`); exit 0 if the copy ran, 40 + errno
if `execve` failed:

```rust
// size = the length of /test/nap, counted with read(2)
let dst = sys::openat(AT_FDCWD, c"/napcopy", O_CREAT | sys::O_RDWR, 0o755) as i32;
sys::ftruncate(dst, size as i64);
if sys::fork() == 0 {
    let m = Region::map_file_shared(size.next_multiple_of(4096),
        PROT_READ | PROT_WRITE, dst, 0).unwrap();
    // copy /test/nap into the mapping, a page at a time, with m.write
    if unmap { let _ = m.unmap(); }
    keel_rt::exit(0)
}
// wait4; pread the first 4 bytes: "\x7fELF" in both modes
let r = sys::execve(c"/napcopy", Some(&[c"/napcopy", c"1"]), &[]);
40 + (-r) as i32 // reached only if execve failed: 48 is ENOEXEC
```

**J2.** Two compartments over one frozen image holding `/shared`, set up
as `phase3_fifo_per_compartment` sets up its FIFO. The program, with the
file open read-only (`struct flock`: `l_type` at 0, `l_start` at 8,
`l_len` at 16; `F_RDLCK` 0, `F_SETLK` 6, as the vendored `libc` crate
has them):

```rust
// `lockshare fill`, in A: until refused, then hold
let mut fl = flock(F_RDLCK, 2 * n as i64, 1);
if sys::fcntl_lock(fd, F_SETLK, &mut fl) != 0 { break; }
// `lockshare try`, in B: 0 if taken, 37 if ENOLCK
let mut fl = flock(F_RDLCK, 1, 1);
sys::fcntl_lock(fd, F_SETLK, &mut fl)
```

**J3.** In the selftest, with `/comp/shrink` and `/comp/other` made
first and `limits(n)` an `n` MiB tmpfs quota:

```rust
let first = compartment::create(b"/comp/shrink", limits(64)).unwrap();
// write 64 MiB - 4096 bytes into the tree with first.tmpfs()
drop(first);                                   // reserved: 64 MiB
let second = compartment::create(b"/comp/shrink", limits(1)); // Ok
// second's quota: 67,104,768 used of 1,048,576; reserved: 1 MiB
let other = compartment::create(b"/comp/other", limits(223)); // Ok
// compartment::tmpfs_reserved(): 224 MiB
```
