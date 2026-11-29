# Phase 3 security audit, second pass

Audit date: 2026-11-29. Commit audited: `f187514` (`main`, which merges
the fixes for the first Phase 3 audit: F-0015 parts 1 and 2, F-0016,
ADRs 0048 and 0049).

**Verdict: not clear to start Phase 4.** The fix for E1 holds for every
kind of object it names, and the first audit's proof of concept (filled
socket buffers) is now stopped at the compartment's limit. But three
other ways to grow kernel memory past a compartment's limit remain, and
`docs/SECURITY-FINDINGS.md` treats that as blocking (F-0011, F-0015):

- **G1:** the new socket registry keeps every closed socket's heap block
  until a compartment is next created. 200 MiB from a compartment
  limited to 8 MiB, and those frames do not come back even after the
  purge.
- **G2:** POSIX record locks are neither charged nor capped. 47 MiB from
  the same 8 MiB compartment, freed when its processes end.
- **G3:** opening a `/proc` file copies it into memory that no
  compartment's quota or limit counts. 257 MiB from the same 8 MiB
  compartment, which also left the tmpfs that every compartment shares
  with 350 KiB free. Freed when the files are closed.

ADR 0048 says "A manifest's `memory` limit now bounds both" user pages
and kernel memory. G1, G2 and G3 are where it does not yet.

This file is a work list in the same form as the earlier audits.

## What was run (QEMU 8.2.2, TCG, no KVM, 4 host cores)

- `cargo test --locked --offline`: passed.
- `cargo xtask audit --offline`: passed (advisory check skipped).
- `cargo xtask test`: phase 0 9/9, phase 1 100/100 and all six scenario
  boots, phase 2 3/3, phase 3 main 60/61. The one failure is
  `compartment.kernel_memory`'s `threads` mode timing out (G5).
- `--phase 3 --scenario escape`, alone on an idle machine: 8/9, the same
  timeout. The escape suite itself (`sec.escape_*`),
  `compartment.kill_during_fork`, `compartment.kill_waiting` and
  `compartment.fifo_per_compartment` passed.
- `--phase 3 --scenario busybox_testsuite`: passed.
  - BusyBox 1.37.0's suite: 896 pass, 27 fail, 12 skipped, 1 untested,
    in 1680 s.
  - Every test that `fixtures/busybox/keel-expected.txt` lists passed.
  - The counts are the same as in the first Phase 3 audit.
- `--phase 3 --scenario conformance`: passed. All 42 programs match
  Linux, and every process and frame outside the heap came back.
- `--phase 3 --scenario release`: passed (`sr21.release_kernel`,
  `sr21.release_ignores_options`).
- CI: run 46283401278 on `main` at `f187514` passed. Run 46232164906 on
  `dc21387` failed on G5.
- Proofs of concept for G1, G2 and G3: three extra modes of
  `user/tests/kmemhog`, run through `compartment.kernel_memory` in a
  scratch worktree. Nothing in the repository was changed. Their loops
  are at the end of this file, for use as regression modes.

Not run: the eight-hour fuzz gate (ADR 0047 records it passing again on
`main`), anything under KVM or on hardware, `cargo xtask dist`.

## E1's fix, re-checked

The nine modes of `compartment.kernel_memory`, clean `main`, one
compartment of 2048 frames (8 MiB) each:

| Mode | Budget used | Frames lost to the system |
| --- | --- | --- |
| `stream1` | 1788 | 770 |
| `stream4k` | 1787 | 1611 |
| `pipe` | 1965 | 1951 |
| `dgram` | 1787 | 714 |
| `epoll` | 2048 | 1718 |
| `maps` | 2048 | 1991 |
| `procs` | 2015 | 1788 |
| `threads` | 2034 (never signalled full: G5) | 2011 |
| `pty` | 1063 | 171 |

Every mode stays within its limit plus the 2048-frame margin, and every
charge is back after the kill and the purge (`after (0, 0)`). `stream4k`
is the first audit's proof of concept; it now stops at the limit instead
of at 3.1 GiB.

## G1 (blocks): closed sockets stay allocated until a compartment is created

**Where.** `kernel/linux-abi/src/socket.rs`:

- line 150: `static SOCKETS: IrqMutex<Vec<Weak<Socket>>>`, the registry
  ADR 0048 added so that `purge_ended` can find rings;
- line 341: every socket made pushes a `Weak` onto it;
- lines 165–166: the only place dead entries are removed is
  `all.retain(|w| w.strong_count() > 0)` inside `purge_ended()`;
- `kernel/linux-abi/src/compartment.rs:41`: `purge_ended()`'s only
  caller, when a compartment is made;
- line 467, `Drop for Socket`: removes the socket's names, not its
  registry entry.

**Mechanism.** A `Weak` keeps the `Arc`'s allocation, `Socket` and all,
after the socket is dropped. Rust 1.92.0 documentation for
`std::sync::Weak`: "a Weak reference does prevent the allocation itself
(the backing store) from being deallocated." So closing a socket runs its
destructor and returns its charge (the budget is right), but its heap
block stays allocated, charged to no one, until the next compartment is
created. A long-running compartment that makes and closes sockets (any
program that talks over Unix sockets, Wine's server among them) grows
this without limit.

The purge does not make the loss temporary. It frees the blocks, but
`hal::heap` never returns a small size class's pages to the frame
allocator (`Heap::deallocate`, small-class branch: the block goes on the
free list and the page stays mapped). The frames stay with the heap until
reboot, usable only for kernel allocations of that size.

**Measured.** A `churn` mode: each of 4 children makes a stream socket
pair and closes both ends, 50,000 times (400,000 sockets). Compartment
limited to 2048 frames:

| | Free frames | Heap pages |
| --- | --- | --- |
| before | 1,031,119 | 870 |
| at the end of the churn | 979,722 | 51,939 |
| after the kill and `purge_ended()` | 979,892 | 51,899 |

- Budget used: 188 of 2048 frames (the five processes; no socket is
  alive).
- Lost: 51,397 frames, about 200 MiB, about 526 bytes per socket made.
  That is 25 times the compartment's limit, and 12.5 times the test's own
  bound (limit plus margin, 4096 frames).
- After the kill and the purge: 170 frames came back.

**Consequence.** By extrapolation from the linear growth (not driven
there), a compartment can push free memory down to the kernel's reserve
on the 8 GB target. There the admission check (`may_run_on_reserve`)
refuses almost every system call in every compartment. The frames do not
come back while the system runs.

**Change.**
- Remove a socket's registry entry when it drops: for example key the
  registry by a socket id and remove the id in `Drop for Socket`, or
  prune dead entries when pushing once the vector is twice the live
  count.
- Independently: a heap that never returns small-class pages turns any
  transient, uncharged kernel allocation peak into a permanent loss.
  Consider returning empty small-class pages to the page source, or at
  least record the high-water behaviour in ADR 0048 and test for it.
- Add `churn` as a mode of `compartment.kernel_memory`.
- Same pattern, minor: `INFLIGHT` (`socket.rs:91`) keeps an entry for
  every compartment that ever passed a descriptor, at zero once they are
  received. Only launches add entries, so it grows by a few dozen bytes
  a launch; remove the entry when its count reaches zero. I checked the
  other global tables (futex waits, user faults, exit statuses, FIFOs,
  ptys, socket names): each removes its entries or is capped.

**Done when.** The `churn` mode loses at most the margin, and the frames
come back after the kill.

## G2 (blocks): record locks are charged to no one and capped by nothing

**Where.**
- `kernel/core/src/lock.rs`: every POSIX lock is a 40-byte `Lock` in a
  per-file `Vec`. `Locks::set` rebuilds that file's `Vec` on every call
  (`with_capacity(len + 1)`, a drain, a sort).
- `kernel/linux-abi/src/fscalls.rs:827`: one global
  `static LOCKS: IrqMutex<Locks>`. Every `set` runs with interrupts
  disabled.
- Nothing counts or charges lock records.
- `kernel/core/src/vfs.rs`, `create_detached` (used by `memfd_create`)
  takes no tmpfs node slot. So the number of files a compartment can lock
  is bounded only by its descriptors (default: 64 processes of 1024).

**Measured.** A `locks` mode: each of 4 children makes 300 memfds and
takes 1,000 one-byte write locks on each, at even offsets so none merge
(1.2 million records). Same 2048-frame compartment:

- Budget used: 188 of 2048 frames.
- Lost: 12,001 frames, about 47 MiB, about 41 bytes a record. That is 6
  times the limit and 3 times the test's bound. No lock was refused.
- After the kill: 11,792 frames came back (free 1,031,122 → 1,019,121 →
  1,030,913; heap pages 870 → 12,714 → 1,052). Each file's `Vec` is a
  large allocation, whose pages the heap does return.
- One `F_SETLK` on a file already holding 1,000 locks took 578 µs, and
  837 µs at 4,000. That is inside the global `IrqMutex`. Building a very
  long list costs time quadratic in its length, so long interrupts-off
  windows are not practical to reach this way; the memory is the
  problem.

**Linux.** It does not charge these to the memory cgroup either: in
v6.12, `fs/locks.c` creates `file_lock_cache` with `SLAB_PANIC` only, no
`SLAB_ACCOUNT`. Keel needs to go further because ADR 0048 promises that
the memory limit bounds kernel memory.

**Change.**
- Charge each record to its owner's compartment through `Held`, as
  sockets and pipes are. Or cap records per process at a number no real
  program reaches.
- Consider a per-file lock, or an ordered structure, so `set` is not an
  O(n) rebuild under a global interrupt-disabling lock.
- Add `locks` as a mode of `compartment.kernel_memory`.

**Done when.** The `locks` mode stays within the limit plus the margin.

## G3 (blocks): `/proc` files are copied into memory no compartment pays for

**Where.**
- `kernel/linux-abi/src/syscall.rs:1497–1511`, `open_proc`: every open
  of a procfs file copies its contents into a new tmpfs node that no
  directory names (`create_detached`).
- `kernel/core/src/vfs.rs:897–923`, `create_detached`: those bytes count
  against the filesystem's cap, `TMPFS_LIMIT`, 256 MiB for the whole
  system. They count against no compartment's tmpfs quota or memory
  limit, and the node takes no slot.
- The comment there gives the reason: "a process holds at most its
  handle limit of them, and each is a few kilobytes". But
  `/proc/<pid>/cmdline` is the process's arguments, up to
  `exec::ARG_LIMIT`, 256 KiB (`kernel/linux-abi/src/exec.rs:56`), and
  1024 handles of 256 KiB is the whole cap.
- Every compartment reaches procfs: any path that starts with `/proc`
  goes there (`split` in `kernel/linux-abi/src/procfs.rs`; `openat`,
  `syscall.rs:1357`).
- The same arguments are also kept in each process:
  - `Process::cmdline` (`kernel/linux-abi/src/process.rs:197`), made at
    exec and copied at every fork (`process.rs:659`);
  - `process_bytes` (`process.rs:281–285`) does not count it.

**Measured.** A `cmdline` mode:
- The harness starts kmemhog with two arguments of 120,000 bytes. One
  argument may be at most 128 KiB (`MAX_ARG_STRLEN`, as on Linux).
- So each forked child's command line is about 240 KB. Each child opens
  `/proc/self/cmdline` until it is refused.
- Same 2048-frame compartment.

Results:
- Budget used: 477 of 2048 frames.
- Lost: 65,919 frames, about 257 MiB. That is 32 times the limit, and 16
  times the test's bound.
- The shared tmpfs: 268,077,684 of its 268,435,456 bytes held, all but
  350 KiB, by about 1,100 snapshots.
- A 4096-byte write in the system tree still fit. The room was there
  because each child closed one snapshot before signalling.
- After the kill: every frame back (`after (0, 0)`, frames outside the
  heap +0).

**Consequence.**
- Any compartment, whatever its tmpfs quota, can fill the tmpfs that
  every compartment shares. Until it closes the files, every write that
  needs more than the room left is `ENOSPC`, in every compartment and in
  the system tree.
- Smaller snapshots, such as `/proc/self/stat`, could take the rest (by
  reading; not run).
- The 257 MiB is charged to no one. It comes back when the files close.

**Linux.** It does not copy at open. v6.12 `fs/proc/base.c`:
- `proc_pid_cmdline_ops` has only `.read` and `.llseek`.
- Each `read()` reaches `get_mm_cmdline`. That reads the target's memory
  with `access_remote_vm`, at most `PAGE_SIZE` at a time, into one page
  from `__get_free_page`, which it frees before returning.

**Change.**
- Charge each snapshot to the opener's compartment: its tmpfs quota and
  its kernel memory (`Held`). Or make `cmdline` at read time from the
  target's memory, as Linux does.
- Count the process's own copy in `process_bytes`, by its length. Or
  read it from the process's memory, as Linux does.
- Add `cmdline` as a mode of `compartment.kernel_memory`, with a check
  that the system tree can still be written while it is full.

**Done when.**
- The `cmdline` mode stays within the limit plus the margin.
- The shared tmpfs keeps room for the other compartments.

## G4 (fix, not reproduced): `sendmsg` allocates up to 2 GiB for control data

**Where.** `kernel/linux-abi/src/socket.rs`, `sendmsg`, lines 1949–1955:
only `msg_controllen > i32::MAX` is refused. Then
`alloc::vec![0u8; m.controllen as usize]` allocates a buffer of the
caller's size, before `copy_from_user`.

**Concern, from the code.**
- The buffer is charged to no one.
- A large heap allocation takes its frames through
  `memory::allocate_zeroed`, which does not respect the reserve, inside
  the heap's interrupt-disabling lock (`kernel/hal/src/heap.rs:86–91`;
  `map_fresh_pages`, `kernel/hal/src/arch/x86_64/paging.rs:509–549`).
- If the frames are not there, the allocation fails and the kernel
  panics, the F-0011 failure mode. The path, checked in the pinned
  toolchain's (1.100.0) library source and the Rust documentation:
  - `map_fresh_pages` unmaps what it mapped and fails, so the heap
    returns null;
  - `vec![0u8; n]` is `alloc::vec::from_elem` (`alloc/src/macros.rs`),
    which for a zero `u8` is `RawVec::with_capacity_zeroed_in`
    (`alloc/src/vec/spec_from_elem.rs`);
  - its failure goes to `handle_error`, then `handle_alloc_error`
    (`alloc/src/raw_vec/mod.rs`);
  - in a binary that does not link `std`, `handle_alloc_error` will
    "call `panic!` with a message" (doc.rust-lang.org,
    `alloc::alloc::handle_alloc_error`);
  - Keel's panic handler prints its banner and halts
    (`kernel/keel-kernel/src/main.rs:400`).

**Linux.** v6.12 `net/socket.c`, `____sys_sendmsg`: `msg_controllen >
INT_MAX` is `ENOBUFS`. A buffer larger than the on-stack one comes from
`sock_kmalloc`, which refuses any size above the socket's `optmem_max`
(`net/core/sock.c`, line 2783), also `ENOBUFS`.

**Not reproduced.** One measurement attempt was inconclusive: the
sending program's output was not visible, so I could not confirm that
its calls reached the allocation, and the system compartment showed no
stall. Treat this as a code-reading finding.

**Change.** Cap control data well below 2 GiB and return `ENOBUFS`
beyond the cap, as Linux does. Keel's parser accepts at most
`SCM_MAX_FD` descriptors and one credentials message, so a cap of a few
KiB, or Linux's `optmem_max`, loses nothing. Add a regression test that
a huge `msg_controllen` is `ENOBUFS` with no allocation.

## G5 (gate reliability): `compartment.kernel_memory`'s `threads` mode times out

- Locally, under TCG, the mode never signalled "full" within its
  120-second window: once with other QEMU runs on the host, and once
  alone on an idle machine. Its memory numbers were within bounds both
  times (budget 2034 and 2048 of 2048; 2011 and 2046 frames lost).
- In CI, run 46232164906 on `dc21387` failed this way: phase 3's main
  boot hit its 180-second timeout during this mode. The serial tail ends
  after `procs`. CI on `f187514` passed.
- Likely cause: about 120 spinning threads share the compartment's fair
  share (ADR 0042), so the children that still have to close
  descriptors, make the ring and write `/done-N` get a 10 ms turn about
  every 1.2 s of the compartment's time.
- Change: cap the number of threads the mode makes, or have the spinners
  stop once the budget is full. Then the acceptance gate does not depend
  on host speed. The project expects `cargo xtask test` to work without
  hardware acceleration (`DEFAULT_TIMEOUT`'s comment in
  `xtask/src/main.rs`).

## G6 (low): one compartment can fill the shared tmpfs

- `TMPFS_LIMIT` is 256 MiB for the whole system
  (`kernel/linux-abi/src/fs.rs:15`).
- The launch ceiling keel-init gives keel-launch allows a single
  compartment 256 MiB of tmpfs (`LAUNCH_CEILING`,
  `user/keel-init/src/main.rs`), and the manifest default is 64 MiB
  (`user/manifest/src/lib.rs`).
- So one manifest asking for the ceiling, or four default ones, can fill
  the shared tmpfs. Then every other compartment's writes, and the
  system tree's, are `ENOSPC`.
- Bounded and clean, but it is the cross-compartment interference P3-S4
  is meant to prevent.
- G3 reaches the same end without any quota at all. Fixing G3 does not
  fix this.
- Change: keep the ceiling well below `TMPFS_LIMIT`, refuse quotas that
  would overcommit it, or reserve a share for the system tree. Not
  measured.

## G7 (low): shared file pages are charged to no one after the last unmap

- `hal::vm`'s `SHARED_PAGES` holds a reference to every page a
  `MAP_SHARED` mapping faulted in, until the file is truncated or freed.
- Each mapping charges its own address space while mapped. Once the last
  mapping is gone, the cached frame is charged to no compartment.
- It is bounded by the file's size (no page is made past the end:
  `read_mapped_page` returns `None` there), and so by the tmpfs quota. At
  most it doubles a compartment's tmpfs allowance outside its memory
  limit.
- Found by reading; not measured.

## G8 (minor): `host.procprobe` fails for long checkout paths

- `user/tests/src/bin/procprobe.rs` copies its own path into a 128-byte
  buffer.
- From a checkout whose binary path is longer (134 bytes in my scratch
  worktree), it panics (exit 101). xtask stops at that first host
  failure, so `cargo xtask test` runs no boot at all. The same binary
  passes from a short path.
- Change: size the buffer from `PATH_MAX`, or skip the check for long
  paths.

## Carried over (known, not new findings)

- **Overcommit.**
  - The launch ceiling allows a compartment 1 GiB of memory, and nothing
    refuses a set of compartments whose limits add up past RAM.
  - With every path charged, overcommit ends in `ENOMEM` at the reserve
    rather than a panic. But compartments that are each within their
    limit can still crowd the others.
  - A policy decision for the owner.
- **PTY_MAX is system-wide** (ADR 0048, "Not yet covered").
- **Boot chain** detects corruption only until the owner signs the
  bootloader and turns on Secure Boot (ADR 0010).

## Checked and found correct in this pass

- **Registries.**
  - `FIFOS` is pruned on every FIFO open (`ready.rs`).
  - `PTYS` reuses dead slots, bounded by `PTY_MAX` (`tty.rs`).
  - `SOCKETS` is the only registry of `Weak` references that grows (G1).
- **tmpfs.**
  - Live slots are counted and given back on removal; inode numbers are
    64-bit.
  - `memfd_create`'s data is charged to the writer's tmpfs quota on its
    first growth. The other detached nodes, procfs snapshots, are not
    (G3).
- **xattr calls** store nothing: `EOPNOTSUPP` after Linux's checks, in
  Linux's order.
- **The audit log** is bounded (the oldest record goes) and denials are
  rate-limited per compartment.
- **Control messages.**
  - `parse_control` reads only within the lengths it has checked.
  - recvmsg's `ControlOut::put` and `put_fds` cannot underflow `left()`.
- **Every other allocation sized by a system call is capped:**
  - `poll` by the handle limit;
  - `select` by `max_fds`;
  - iovecs by `UIO_MAXIOV`;
  - addresses by the sockaddr size;
  - datagrams by the send buffer;
  - reads and writes by a chunk constant.
- **`epoll_wait`** copies events out as it collects them, with no buffer
  of `maxevents`.
- **`lseek`** uses checked arithmetic throughout.
- **Terminals.**
  - `TIOCSTI`, `TIOCCONS`, `TIOCVHANGUP` and packet mode are `ENOTTY`.
  - `TIOCSPGRP` requires the caller to control the terminal, be in its
    session, and be in the terminal's compartment.
  - So no input injection or foreground-group hijack across
    compartments.

## Not read

- The bodies of `socket.rs`, `epoll.rs`, `tty.rs`, `procfs.rs` and
  `fscalls.rs` beyond the paths above.
- `core/acpi.rs`, `cpuvuln.rs`, `crypto.rs`, `keyboard.rs`.
- The APIC and PS/2 drivers.
- `selftest.rs` beyond the tests used here.
- The `user/` programs.
- A clean result above says nothing about those.

## Regression modes for G1, G2 and G3

Each added as an arm of `child()` in `user/tests/src/bin/kmemhog.rs`,
run with `compartment.kernel_memory`'s harness (4 children, 2048
frames). The proof-of-concept runs also lengthened the harness's "full"
wait, which the lock mode needs under TCG. G3's mode needs the harness
to give it a long command line, as shown after the arms.

```rust
// G1: make and close socket pairs; nothing stays alive.
b"churn" => {
    for _ in 0..50_000u32 {
        let Some(sv) = socketpair(SOCK_STREAM) else { break };
        sys::close(sv[0]);
        sys::close(sv[1]);
    }
}
// G2: one-byte write locks at even offsets, so none merge.
b"locks" => {
    for _ in 0..300 {
        let fd = sys::memfd_create(c"m", 0);
        if fd < 0 { break; }
        for j in 0..1000u64 {
            let mut fl = [0u8; 32];                       // struct flock
            fl[0..2].copy_from_slice(&1i16.to_le_bytes()); // F_WRLCK, SEEK_SET
            fl[8..16].copy_from_slice(&((2 * j) as i64).to_le_bytes());
            fl[16..24].copy_from_slice(&1i64.to_le_bytes());
            if sys::fcntl_lock(fd as i32, 6, &mut fl) != 0 { break; } // F_SETLK
        }
    }
}
// G3: hold /proc/self/cmdline snapshots until refused.
b"cmdline" => while sys::openat(AT_FDCWD, c"/proc/self/cmdline", sys::O_RDONLY, 0) >= 0 {},
```

For G3, in `phase3_kernel_memory` (`kernel/keel-kernel/src/selftest.rs`),
start kmemhog with two long arguments. The forked children inherit
them:

```rust
let big = alloc::vec![b'a'; 120_000];
let args: [&[u8]; 5] = [PROGRAM, mode.as_bytes(), b"4", &big, &big];
```
