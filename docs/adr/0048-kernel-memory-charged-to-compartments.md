# ADR 0048: kernel memory charged to compartments

Status: accepted (Phase 3 audit E1, parts 1 and 2). Extends ADR 0014 (the memory
budget), ADR 0028 (descriptors in flight) and ADR 0042 (limits).

## Context

The Phase 3 audit (`docs/PHASE3-AUDIT.md`, E1, blocking) found that a
compartment's memory limit bounded only its user pages and page tables
(`hal::vm::Account`). Memory its programs made the kernel hold was
charged to no one:
- socket queues, up to SO_SNDBUF (208 KiB) each;
- pipe buffers, 64 KiB each.

The audit's proof of concept: in a compartment limited to 8 MiB, 15
children held 206 MiB of socket data each, 3.1 GiB in all, and
`compartment.under_load` failed. Driven further, free memory would reach
the kernel's reserve, every compartment's calls would be ENOMEM, and an
allocation that cannot fail would panic the kernel.

Writing the fix found two more ways in:
- **Small writes.** A stream socket's room was SO_SNDBUF less the bytes
  queued, and every write is a queued part of its own. So 1-byte writes
  could queue about 208,000 parts per socket, each with its bookkeeping:
  about 20 MiB a socket, a hundred times its buffer. Linux counts each
  buffer's `truesize`, bookkeeping included.
- **Rings.** A socket sent over itself and closed keeps its queue, and
  what is in it, for ever: Keel has no garbage collector for descriptors
  in flight (ADR 0028). The memory outlives the compartment, so a program
  launched again and again could leak without limit, charged or not.

Linux charges the same memory to the memory cgroup:
- socket buffers (`mem_cgroup_charge_skmem`);
- pipe pages (`__GFP_ACCOUNT`);
- epoll items and sockets (`SLAB_ACCOUNT`).

## Decision

### One budget, counted in bytes

- **`keel_core::compartment::KernelMemory`:** each compartment's count of
  bytes held for it. It charges its memory budget (the frames of
  `memory_frames`) a frame for every 4096 bytes or part of them, over
  everything together, so many small objects do not each cost a frame.
- **One limit:** user pages and kernel memory share it. A manifest's
  `memory` limit now bounds both, and there is no second limit to set.
- **`Held`:** the bytes one object holds, given back when it is dropped.
  The kernel's own objects hold nothing (`Held::none`).
- **Concurrency:** charges and releases are lock-free, with
  compare-and-swap. The frames charged always match the bytes held
  (host-tested with 8 threads).

### What is charged

| Object | Held | To |
| --- | --- | --- |
| A socket | its size and 256 bytes | the compartment that makes it; an accepted connection's side, the listener's |
| A queued part (stream or datagram) | its bytes and 768 (`SEGMENT_OVERHEAD`) | the sending socket's compartment |
| A pipe, or a FIFO's pipe | its objects (the pipe and two ends) and its buffer's whole capacity | the compartment that makes it (a FIFO's first opener) |
| An epoll instance | its size and 128 bytes, and 512 for each registration | the compartment that makes it |
| An eventfd | its size and 64 bytes | the compartment that makes it |

- **The 768:** measured on Linux 6.18, as root and as nobody. Each write
  of up to 100 bytes takes 766 of a Unix socket's 212,992-byte send
  buffer (278 fit); a 4096-byte write takes 4841 (44 fit). Keel's own
  part is smaller, so the charge bounds its real memory.
- **The 768 also counts against SO_SNDBUF.** A stream's room is SO_SNDBUF
  less the queue's `truesize`, and a datagram's send-buffer charge is its
  truesize, so a socket holds about SO_SNDBUF of memory whatever the size
  of its writes.
- **The 512 a registration:** 256 at first, measured too low. Filling
  registrations, the system lost 1,240 frames more than the charge, about
  390 bytes a registration; at 512 it loses less than it is charged.
- **A pipe's buffer** doubles as it grows, up to 64 KiB, and is charged
  at its capacity, which is what it pins. It is freed, and the charge
  given back, when the pipe empties.

### When the budget is full

Each refusal answers with what Linux answers when an accounted
allocation fails:

| Call | Answer |
| --- | --- |
| socket, socketpair, pipe2, epoll_create, eventfd, opening a FIFO first | ENOMEM |
| a stream write | what was sent, or ENOMEM |
| a datagram send | ENOMEM |
| a pipe write | what was written, or ENOMEM |
| epoll_ctl ADD | ENOMEM (epoll_ctl(2): "insufficient memory to handle the requested op control operation") |
| connect | ENOMEM (its accepting side cannot be made) |

### Rings: emptied when their compartment has ended

- **`socket::purge_ended`:** empties the receive queues, and listening
  queues, of every socket whose compartment has no process left.
  - **Why that is enough:** inside a compartment, nothing but a
    descriptor in flight can keep a socket alive once its processes are
    gone, so this frees every ring.
  - **What can be lost:** a socket that a process of another compartment
    still holds (one the launcher was given) loses its unread data.
- **When it runs:** every compartment's making runs it first, so every
  launch frees what ended launches left. A registry of sockets (weak
  references) finds them.

## Evidence

- **Host tests:**
  - `keel_core::compartment`, 2:
    - bytes held together share frames;
    - a refusal changes nothing;
    - resizing and dropping give back;
    - user pages and kernel bytes share one limit;
    - 8 threads charging and releasing keep the frames equal to the
      bytes, and within the limit.
  - `keel_core::pipe`:
    - a pipe's buffer is charged as it grows, and doubles, not per write;
    - past the budget it is refused, with nothing written;
    - reading it empty gives everything back;
    - an uncharged pipe is never refused.
- **`compartment.kernel_memory`** (phase 3, and the escape scenario):
  `user/tests/kmemhog MODE 4` runs in each of five modes, each in a fresh
  compartment of 2048 frames (8 MiB). Its 4 children each fill one kind
  of object until refused, and then each leaves a ring:

  | Mode | Fills | Budget used | Frames the system lost |
  | --- | --- | --- | --- |
  | `stream1` | stream socket pairs, 1-byte writes | 1788 | 806 |
  | `stream4k` | stream socket pairs, 4096-byte writes | 1578 | 1540 |
  | `pipe` | pipes | 1807 | 1921 |
  | `dgram` | datagram socket pairs | 1787 | 753 |
  | `epoll` | epoll registrations of 500 pipes | 2048 | 1820 |

  Each must:
  - keep the budget within its limit;
  - make the system lose at most the limit and 2048 frames of margin, for
    what is not yet charged (part 2);
  - leave another program able to run;
  - after the kill and the purge, give back every charge and frame.

  The audit's proof of concept lost about 800,000 frames (3.1 GiB).
- **Mutations,** each caught, each by its own mode:

  | Mutation | Caught by |
  | --- | --- |
  | holds never charge (the code before) | every mode: 79,506 frames lost in `stream1` |
  | no purge of ended compartments | every mode: 11,040 bytes still held after the kill |
  | pipe buffers not charged | `pipe` |
  | stream parts not charged | `stream1` and `stream4k`: 79,507 frames lost |
  | epoll registrations not charged | `epoll`: 9,502 frames lost |

  Pipes not charged first survived, when one run filled every kind in
  turn: the sockets used up the budget, so no pipe was ever filled. Each
  kind now has a run of its own.

## Part 2: what is bounded by other limits

Part 1 left kernel memory that other limits bound (the map cap, the
process limit, the descriptor limit, PTY_MAX) but the memory limit did
not. A compartment with a small memory limit and a large process limit
could still hold much more than its memory limit. Now charged too:

| Object | Held | Where |
| --- | --- | --- |
| A VMA | three times its tree entry, in frames, with the space's pages | `hal::vm`, before each map, unmap and mprotect (room for the two a split adds; ENOMEM if none), settled to the real count after, and the copy's at fork |
| A thread | `THREAD_BYTES`: its 64 KiB kernel stack and a page for its FPU state and scheduler entry | spawn, fork and clone; held in its thread record until it exits |
| A process | its structure and the largest descriptor table its limit allows | spawn and fork; held in the process record until it is reaped |
| A pty pair | `PTY_BYTES`: both sides' flip, read and echo buffers at their caps, and the pair | the compartment that opens /dev/ptmx |

- **VMAs:** twice the entry was measured too low. A space of single-page
  mappings cost the system 1.3 times its charge. Three times covers it
  (1,994 frames lost against 2,048 charged).
- **Descriptor tables** are charged at their limit up front, so opening a
  descriptor never fails for memory.
- **Refusals:** fork, clone and spawn are ENOMEM (fork(2): "failed to
  allocate the necessary kernel structures because memory is tight").
  mmap, munmap and mprotect are ENOMEM, as at the map count limit.

### keel-rt: a thread that spins

`sys::spawn_spinning_thread` made a thread with clone that ran only
`pause; jmp` for ever, never Rust code (since the second audit,
`sys::spawn_sleeping_thread`, whose thread sleeps in poll instead; see
below), so the test can make threads
without a thread library. Its assembly and reasoning are in
`user/keel-rt/src/sys.rs`:
- the system-call convention, and clone's x86-64 argument order (Linux
  v6.12 `kernel/fork.c`, no CLONE_BACKWARDS);
- a new stack pointer of 0 keeps the caller's, which the child never
  touches;
- the flags, from `include/uapi/linux/sched.h`.

### Evidence, part 2

`compartment.kernel_memory` gained four modes, each in its own 8 MiB
compartment (with a process limit of 1024, so that memory, not the count,
stops `procs` and `threads`):

| Mode | Fills | Budget used | Frames the system lost |
| --- | --- | --- | --- |
| `maps` | single-page mappings, alternately readable and not | 2048 | 1994 |
| `procs` | forked processes | 2015 | 1789 |
| `threads` | spinning threads | 2041 | 2006 |
| `pty` | pty pairs | 1063 (PTY_MAX, 64, stops it first) | 170 |

Mutations, each caught by its mode:

| Mutation | Caught by |
| --- | --- |
| a clone's thread not charged | `threads`: 17,506 frames lost |
| a new process's structure and first thread not charged | `procs`: 5,197 frames lost |
| VMAs not charged | `maps`: 11,056 frames lost |
| pty pairs not charged | `pty`: the budget not filled (188 frames used) |

## Amended: the second Phase 3 audit (G1, G5)

`docs/PHASE3-AUDIT-2.md` re-checked this ADR. Two fixes here:

- **G1, the registry (F-0017).** The registry of sockets held a `Weak`
  for every socket ever made, pruned only by the purge. A `Weak` keeps
  the allocation, so each closed socket's heap block stayed, charged to
  no one: 200 MiB from 400,000 sockets in an 8 MiB compartment. Now:
  - the registry is a map by inode number, and `Drop for Socket` removes
    its entry;
  - `purge_ended` upgrades under the registry's lock but filters and drops
    outside it, since dropping the last reference runs that `Drop`;
  - `INFLIGHT` removes a compartment's entry when its count reaches zero.
- **The heap keeps small pages.** `hal::heap` never gives a small size
  class's pages back to the frame allocator. So any uncharged kernel
  allocation that peaks becomes a permanent loss to its size class. Every
  object a compartment can multiply is now charged while it lives, so the
  peak is bounded by the limit. What the heap keeps after it is reused for
  later allocations of the same size (the modes below lose about the same
  each time they run).
- **G5, the `threads` mode.** About 120 threads that spun shared the
  compartment's CPU share with the children still finishing, which then
  took more than the 120-second window under TCG. They now sleep in
  `poll(NULL, 0, -1)` (`sys::spawn_sleeping_thread`). They cost what a
  spinning thread costs, and the mode now ends in seconds.
- **G5's other cause, found after.** CI then timed out in the same mode
  once more (run 179, first attempt; its rerun passed), with every thread
  asleep. Reproduced locally (4 of 36 runs of the mode) and found in the
  test, not the kernel: kmemhog's children started filling as soon as
  they were forked, so in `threads` the first could fill the budget
  before the parent forked the last. That fork was ENOMEM, the parent
  exited with 92, and `/full` never came. Each child now waits for a
  `/go` the parent writes once all are forked: 24 of 24 runs then
  passed.

- **G2, record locks (F-0019).** Each owner's POSIX lock records are
  counted over every file (`Locks::held_by`) and charged to its
  compartment at 128 bytes a record (`LOCK_RECORD_BYTES`): the 40-byte
  record, its file's vector's spare, and a file's own map entry and
  vector when it holds a single lock. A change that would add a record
  past the limit is ENOLCK, as Linux's `posix_lock_inode` when an
  allocation fails; one that does not add a record (a merge, an unlock
  that splits nothing) is never refused. Not changed: `Locks::set` still
  rebuilds its file's vector under the global lock, with interrupts
  disabled. The audit measured 578 µs at 1,000 locks on one file under
  TCG; the charge now bounds a compartment's records, and with them that
  time.

A tenth mode, `churn`: each of 4 children makes and closes 20,000 stream
socket pairs, none left alive. It must fill no budget, and the system must
lose at most the limit and the margin:

| Mode | Budget used | Frames the system lost |
| --- | --- | --- |
| `churn` | 188 | 170 (21,797 with the registry entry kept) |
| `threads` | 2041 | 2012 |

- **G3, procfs snapshots (F-0020).** A snapshot's bytes and 512 bytes
  for its node, map entry, open file and `Arc`s
  (`SNAPSHOT_OBJECT_BYTES`) are charged to the opener's compartment
  (`Fs::create_snapshot`), and are no longer the shared tmpfs's. A
  process's own charge (`process_bytes`) now includes its command line
  and program path, which fork copies.

An eleventh, `locks`: the audit's loop, one-byte write locks at even
offsets on up to 300 memfds a child.

| Mode | Budget used | Frames the system lost |
| --- | --- | --- |
| `locks` | 1736 | 668 (11,825 with the records charged nothing) |

A twelfth, `cmdline`: kmemhog is started with two arguments of 120,000
bytes, and each child holds `/proc/self/cmdline` open until refused.
Every mode now also checks that the shared tmpfs grew by at most 64 KiB
and that a page can still be written in the system tree.

| Mode | Budget used | Frames the system lost | Shared tmpfs growth |
| --- | --- | --- | --- |
| `cmdline` | 1417 | 1173 | 0 bytes |
| with the old snapshots | 771 | 65,226 | 262,588,444 bytes |
| with the snapshot's bytes uncharged | 1277 | 239,725 | 0 bytes |

## Not yet covered

- **exec holds two charges for a moment.** It charges the new program's
  process structure and strings before its point of no return, and the
  old charge goes only when it is replaced, so an exec near the
  compartment's limit can be ENOMEM where it would fit afterwards (third
  Phase 3 audit, a note). Accepted: the other order would let an exec fail
  after the old program is gone.

- **PTY_MAX is system-wide.** There are 64 pty pairs in all. A
  compartment granted /dev/ptmx can open them all within a 4 MiB charge,
  leaving none for other compartments. Linux has a system-wide limit as
  well (`/proc/sys/kernel/pty/max`), with a reserve for the first devpts
  instance. A per-compartment share is the fix to make when ptys are
  granted widely; keel-launch grants /dev/ptmx only to a manifest that
  asks for it.
- **The estimates** (768 a queued part, 512 a registration, three times
  a VMA's entry, a page beside each kernel stack) are checked by the
  test's measurement, not derived from the allocator. A change of
  allocator or of these structures should be measured again.
