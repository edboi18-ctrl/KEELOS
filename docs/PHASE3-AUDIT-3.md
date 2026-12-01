# Phase 3 security audit, third pass

Audit date: 2026-11-30. Commit audited: `6e39b31` (`main`, which merges
the fixes for the second pass, PRs #13 and #14).

**Verdict: not clear to start Phase 4.** Every finding of the second pass
is fixed, and each one's regression mode passes. But G7's fix opened a
new hole:

- **H1 (blocks):** when the last mapping of a file goes, the kernel
  writes its cached shared pages back into the file. It reads each page's
  frame without holding a reference to it. A second write-back of the
  same file, started meanwhile, frees those frames, and others get them.
  The first one then copies whatever they now hold into the file. In the
  probe, 28 of a file's 61 pages came back holding another process's
  private memory. The frame allocator is one for the whole system, so
  the memory read can be anyone's: another compartment's, or the
  kernel's. That is worse than the memory-limit findings of the earlier
  passes.

One more finding should be fixed before ADR 0050's guarantee is relied
on:

- **H2 (fix):** a private root (`writable = "private"`) keeps its files
  from one launch to the next. But each launch's compartment gets a fresh
  quota and gives its reservation back when it ends. So every launch can
  add another full quota to the shared tmpfs. In the probe, three
  compartments with 8 MiB quotas left 24 MiB in one tree, with nothing
  reserved for it.

Separately, `docs/adr/0051-keyboard-input-and-the-clipboard.md` records
the owner's clipboard idea as a proposal for the display phase. It is a
design, not a finding.

This file is a work list in the same form as the earlier audits.

## What was run (QEMU 8.2.2, TCG, no KVM, 4 host cores)

- `cargo test --locked --offline`: passed.
- `cargo xtask audit --offline`: passed.
- `cargo xtask test --timeout 2400`: phases 0, 1 (every scenario) and 2
  passed. Phase 3 main: 63/63.
- Phase 3's scenarios, in the same run:
  - busybox_testsuite passed. BusyBox 1.37.0's suite: 896 pass, 27 fail,
    12 skipped, 1 untested, in 1476 s. Every test that
    `fixtures/busybox/keel-expected.txt` lists passed; the counts are the
    same as in the earlier passes.
  - conformance passed: all 42 programs match Linux.
  - The release checks passed (`sr21.release_kernel`,
    `sr21.release_ignores_options`).
- `--phase 3 --scenario escape`: 9/9, `compartment.kernel_memory`
  included.
- xtask still prints "phase in progress; acceptance not yet complete"
  for phase 3, as in the earlier passes: its phase table has
  `complete: false` (`xtask/src/qemu.rs:74`). Setting it is the owner's
  step once the phase is accepted.
- Probes for H1 and H2 in a scratch worktree. Nothing in the repository
  was changed. Their code is at the end of this file.

Not run: the eight-hour fuzz gate, anything under KVM or on hardware,
`cargo xtask dist`.

## The second pass's findings, re-checked

| Finding | Fix | Checked |
| --- | --- | --- |
| G1, socket registry | Keyed by socket inode, removed in `Drop for Socket`; `INFLIGHT` drops entries at zero | `churn`: budget 188, 170 frames lost (was 51,397). Inode numbers come from a 64-bit counter (`socket.rs:288`), so two sockets never share an entry. |
| G2, record locks | Each owner's records counted over every file; 128 bytes a record charged; ENOLCK past the limit | `locks`: budget 1736, 668 lost (was 12,001). Every change to the table (`set`, `release`, `release_owner`) updates the counts, so the unsigned subtraction in `count` cannot underflow. A refusal changes nothing. |
| G3, `/proc` snapshots | `create_snapshot`: kernel memory charged to the opener, outside the tmpfs; read-only. Command line in `process_bytes` at spawn, fork and exec | `cmdline`: budget 1417, 1174 lost, tmpfs grew 0 (was 65,919 lost) |
| G4, `sendmsg` control | ENOBUFS at `optmem_max` (128 KiB) or more, before allocating | As Linux v6.12 `sock_kmalloc`: with nothing else held, a size equal to `optmem_max` already fails its `size < optmem_max` test |
| G5, `threads` mode | Threads sleep in `poll(NULL, 0, -1)` | Signals full in the main boot (budget 2041, 2006 lost). The assembly is checked below. |
| G6, tmpfs quotas | Reserved from the shared tmpfs at creation (ADR 0050) | `compartment.tmpfs_shares` passes. See H2 for what the reservation misses. |
| G7, shared pages | Written back and freed when the last mapping goes | Frees them as intended, but see H1 |
| G8, `procprobe` | Paths up to `PATH_MAX` | `host.procprobe` passed from a 134-byte scratch path |

The twelve modes of `compartment.kernel_memory` on clean `main`, each in
a compartment of 2048 frames (8 MiB). All signalled full, kept the
shared tmpfs at +0 bytes with the system tree writable, and gave
everything back (`after (0, 0)`):

| Mode | Budget used | Frames lost |
| --- | --- | --- |
| `stream1` | 1788 | 761 |
| `stream4k` | 1787 | 1612 |
| `pipe` | 1968 | 1954 |
| `dgram` | 1787 | 721 |
| `epoll` | 2048 | 1719 |
| `maps` | 2048 | 1992 |
| `procs` | 2015 | 1788 |
| `threads` | 2041 | 2006 |
| `pty` | 1063 | 170 |
| `churn` | 188 | 170 |
| `locks` | 1736 | 668 |
| `cmdline` | 1417 | 1174 |

## H1 (blocks): the write-back reads frames it holds no reference to

**Where.** `kernel/hal/src/vm.rs`, `shared_write_back`, called from
`object_mapped` (`kernel/linux-abi/src/fs.rs`) when the last address
space stops mapping a file:

1. It copies the file's `(offset, Frame)` pairs out of `SHARED_PAGES`
   and drops the lock. `Frame` (`keel_core::frame::Frame`,
   `kernel/core/src/frame.rs:15–16`) is a plain frame number, `Copy`.
   Copying it takes no reference.
2. Then, for each page with no lock held, it reads the frame
   (`memory::read_frame_at`) and passes the bytes to the closure. The
   closure writes them into the file where they differ from it.
3. Only after that does it check, under the lock, that the cache entry
   is unchanged and the cache holds the only reference, and free it.

**Mechanism.**
- **Preemptible.** System calls run with interrupts enabled whenever no
  lock is held (`kernel/hal/src/syscall.rs:105–110`). The timer switches
  threads on the way out of its interrupt (`interrupts.rs:58`,
  `sched::preempt_if_needed`), kernel mode included. So the loop can be
  switched out between step 1 and any page's step 2.
- **A second write-back meanwhile.** Another thread or process that can
  open the file maps it and unmaps it. That starts a second
  `shared_write_back` of the same file, which finds the same pages,
  writes them back, and frees each frame. `unmap` drops the page-table
  references before it reports the change (`vm.rs:519–533`), so the
  cache's reference is the last one.
- **The frames go to someone else.** The frame allocator is next-fit, and
  its cursor stays at the last allocation (`FrameAllocator::allocate`,
  `frame.rs:208`). Pages faulted in just before are near it, so the next
  allocations in the system, by anyone, get them.
- **The first write-back reads them.** `read_frame_at` refuses only a
  frame with no references (`memory.rs:399–418`). A reused frame has
  them, so the first write-back reads it and writes its bytes into the
  file. Its final check then finds the entry gone and frees nothing, so
  there is no double free, only the read.

**Measured.** A scratch kernel sleeps 300 ms once, between steps 1 and 2,
in place of a timer interrupt at that point. A program in the system
compartment:
1. makes a 61-page memfd and forks;
2. the parent maps it shared, fills it with `A` and unmaps it, so its
   write-back sleeps;
3. the child maps and unmaps the file (the second write-back, which
   frees the frames), then fills fresh private pages with `Z`;
4. the parent reads its file.

Results:
- 28 of the file's 61 pages held the child's `Z` bytes: its private
  memory, which the file was never given.
- 3 more held bytes that were neither `A` nor `Z`, from frames something
  else took.
- `probe.wbrace` exit 1.

**Consequence.**
- **Reading others' memory.** The victim in the probe was the program's
  own child, but the allocator does not care whose allocation takes a
  frame. A compartment that repeats this reads pages just handed to
  other compartments, or to the kernel's own heap, which holds every
  compartment's socket and pipe data.
- **Not a timing accident.** The window is a normal preemption point. A
  program can widen it with a large file, since the loop does a read and
  a write per page, and it can repeat the attempt without limit. It
  needs only a file of its own and a second thread or process.
- **Lost updates too.** Two write-backs of one file can also overwrite
  newer bytes with older ones.
- **New.** This came with the G7 fix (`8ae7bf4`). Before it, pages
  stayed cached until the file shrank or went.

**Change.**
- Hold a reference for the whole time a frame is used: take one
  (`memory::retain`, `kernel/hal/src/memory.rs:304`) for each frame while
  collecting under the lock, and release it after the write. The "only
  the cache's reference" test then becomes two. Or read each frame under
  the lock, after checking the entry still names it.
- Serialize write-backs of one file, for example by marking the file
  while one runs, so a second waits or skips. That also prevents the
  lost update.
- Regression test: the probe below, with a selftest-only yield point in
  place of the sleep. ADR 0043 keeps such hooks out of release builds.

**Done when.** The probe's file holds only its own bytes, with the yield
point in place.

## H2 (fix): a private root outlives its reservation, and each launch adds a quota

**Where.**
- `user/manifest/src/lib.rs:107`: `writable = "private"` is "a private
  tree that keeps its changes from one launch to the next". Only an
  ephemeral root is removed when its compartment ends (`launch` in
  `user/keel-launch/src/main.rs`, after the wait).
- `Compartment::new` (`kernel/core/src/compartment.rs:374`): every
  compartment gets a new `Quota` with nothing used.
- ADR 0050: the reservation (`Share`) goes back when the compartment is
  dropped.
- A file stays charged to the quota of whoever created or grew it (the
  node holds an `Arc<Quota>`), so the old launches' files stay charged
  to quotas no compartment owns.

**Mechanism.** Each launch of the same manifest:
- reserves one quota;
- can write a whole quota of new files into the tree, since its quota
  starts empty;
- then ends and gives the reservation back, while the files stay.

**Measured** (kernel-side, in the scratch boot): three compartments, one
after another, over the same tree, each with an 8 MiB quota.
- Each wrote 8,384,512 bytes; none was refused.
- The tmpfs went from 3,339,098 to 28,492,634 bytes used.
- Reserved: 0 before, 8 MiB while one lived, 0 after.

**Consequence.**
- ADR 0050 says "each compartment can always fill its own quota, whatever
  the others hold, and the system tree always has its share". A manifest
  launched again and again breaks both, until the tmpfs is full.
- tmpfs data is RAM outside every memory limit (ADR 0050, "Not yet
  covered"), so this is also up to 256 MiB of RAM that no compartment's
  limit counts.

**Change.**
- Give a private tree one quota and one reservation for as long as the
  tree exists, not for as long as a compartment runs in it. For example,
  keep both with the tree, keyed by its root's inode.
- Or, at creation, charge the new compartment's quota with what the
  tree already holds, and refuse the launch if that does not fit.

**Done when.** Launching the same private-root manifest repeatedly never
makes the tree hold more than its quota.

## H3 (low): a lock change rebuilds its file's list under a global interrupts-off lock

- `Locks::set` still rebuilds the file's whole `Vec` (copy, sort) inside
  `LOCKS`, an `IrqMutex`.
- G2's charge now bounds the list by memory: 65,536 records in an 8 MiB
  compartment, about 8 million at the 1 GiB launch ceiling.
- At 4,000 records a call took 837 µs under TCG in the second pass, and
  the cost grows with the list. A compartment with a large limit can
  make each call hold interrupts off for milliseconds.
- Building such a list costs time quadratic in its length, so this is
  latency, not a lock-up.
- Change: a per-file lock and an ordered structure, so a change is
  O(log n) and does not disable interrupts system-wide.

## Notes (no change needed now)

- **`spawn_sleeping_thread` shares its parent's stack pointer** (a new
  stack pointer of 0 in clone). Its loop touches no memory. But a signal
  with a handler delivered to it would write a signal frame on the
  parent's stack. kmemhog installs no handlers, so it is fine as a test
  helper. The spinning version it replaced had the same property.
- **`exec_charge` is taken before the old charge is dropped**, so for a
  moment both are held. An exec near the compartment's limit can be
  ENOMEM where it would fit afterwards. Acceptable; worth a line in ADR
  0048.

## Checked and found correct in this pass

- **The G5 assembly** (`spawn_sleeping_thread`, `user/keel-rt/src/sys.rs`),
  instruction by instruction:
  - **`syscall`:** clone, with RAX 56, flags in RDI, and RSI, RDX, R10,
    R8 at 0.
  - **The numbers and flags:** `SYS_clone` 56, `SYS_poll` 7, and
    `CLONE_VM` 0x100, `CLONE_FS` 0x200, `CLONE_FILES` 0x400,
    `CLONE_SIGHAND` 0x800, `CLONE_THREAD` 0x10000, `CLONE_SYSVSEM`
    0x40000. All match the vendored `libc` crate
    (`vendor/libc/src/unix/linux_like/linux/musl/b64/x86_64/mod.rs`,
    lines 175, 224 and 1123–1132).
  - **`test rax, rax` / `jnz 3f`:** the parent (TID or −errno, never 0)
    leaves the block. The child (0) enters the loop.
  - **The loop:**
    - `mov eax, 7`; `xor edi, edi`; `xor esi, esi`; `mov edx, -1`;
      `syscall`; `jmp 2b`.
    - 32-bit writes zero-extend into the full register (Intel SDM Vol. 1
      §3.4.1.1), so the call is `poll(NULL, 0, 0xFFFF_FFFF)`.
    - Keel's `poll` takes the timeout as `i32` (`ready.rs:889`), so that
      is −1: wait for ever.
  - **The operand rules hold.**
    - For an `in` operand, "The allocated register must contain the same
      value at the end of the assembly code" (The Rust Reference, "Inline
      assembly", doc.rust-lang.org, read 2026-11-30).
    - Only the parent reaches the end. Its RDI, RSI, RDX, R10 and R8 are
      unchanged, since `syscall` destroys only RCX and R11, which are
      declared as discarded outputs.
    - The child changes registers but never leaves the loop.
    - `nostack` is right: nothing pushes.
- **The scheduler fix** (`da277aa`): the sleeping thread's own deadline
  is now counted in `NEXT_WAKE_NS`. `sched.sleep_short` passes.
- **Snapshots:**
  - charged as their size plus 512 bytes, at open, including the empty
    ones made for `/proc` directories;
  - a refused charge drops only the copy just made;
  - writes are EINVAL and a truncation does nothing;
  - the charge goes with the node, when the last descriptor closes.
- **Shared-page write-back locking:**
  - `shared_write_back` takes `SHARED_PAGES` and the filesystem's lock
    one at a time, never one inside the other.
  - `unmap` reports after dropping the address-space lock.
  - So no deadlock. H1 is the only problem found there.

## Not read

- The bodies of `socket.rs`, `epoll.rs`, `tty.rs`, `procfs.rs` and
  `fscalls.rs` beyond the paths above.
- `core/acpi.rs`, `cpuvuln.rs`, `crypto.rs`, `keyboard.rs`.
- The APIC and PS/2 drivers.
- `selftest.rs` beyond the tests used here.
- The `user/` programs other than kmemhog, keel-launch's launch path and
  keel-rt's thread helper.
- A clean result above says nothing about those.

## Probes for H1 and H2

**H1.** In the scratch kernel, inside `shared_write_back` right after the
pages are collected (for the regression test, a selftest-only yield in
the same place):

```rust
static WB_PROBE: AtomicBool = AtomicBool::new(true);
if pages.len() == 61 && WB_PROBE.swap(false, Ordering::Relaxed) {
    crate::sched::sleep_ms(300); // stands in for a timer preemption here
}
```

Then a program (`user/tests/src/bin/wbrace.rs` in the scratch tree, run
with `run_test_program`):

```rust
let fd = sys::memfd_create(c"wb", 0) as i32;
sys::ftruncate(fd, (61 * PAGE) as i64);
if sys::fork() == 0 {
    sleep_ms(100); // the parent's write-back is now asleep
    let m = Region::map_file_shared(61 * PAGE, PROT_READ, fd, 0).unwrap();
    let _ = m.unmap(); // a second write-back: frees the frames
    let z = Region::map(4 * 61 * PAGE, PROT_READ | PROT_WRITE).unwrap();
    for i in 0..4 * 61 { z.write(i * PAGE, &[b'Z'; 4096]); }
    sleep_ms(2000);
    keel_rt::exit(0);
}
let m = Region::map_file_shared(61 * PAGE, PROT_READ | PROT_WRITE, fd, 0).unwrap();
for i in 0..61 { m.write(i * PAGE, &[b'A'; 4096]); }
let _ = m.unmap(); // the last mapping: this write-back sleeps
// pread each page: anything but 'A' came from a frame the file never had
```

**H2.** In the selftest, with `/comp/tree` made first:

```rust
let limits = Limits { tmpfs_bytes: 8 << 20, tmpfs_nodes: 64, ..Limits::UNLIMITED };
for launch in 0..3u8 {
    let c = compartment::create(b"/comp/tree", limits).unwrap();
    let quota = c.tmpfs().cloned();
    fs::with(|f| {
        let dir = f.lookup(ROOT, ROOT, b"/comp/tree")?;
        let ino = f.create_file_as(dir, &[b'f', b'0' + launch], 0o644, quota.as_ref())?;
        f.write_as(ino, 0, &vec![7u8; (8 << 20) - 4096], quota.as_ref())
    }); // Ok each time
    drop(c); // its reservation goes back; the file stays
}
// The tree holds three quotas' worth; compartment::tmpfs_reserved() is (0, 0).
```
