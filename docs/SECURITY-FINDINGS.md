# Security findings

Any way out of a compartment, kernel memory disclosure, or unchecked user
pointer is recorded here and blocks the current phase until it is fixed
and covered by a regression test (spec section 1, security rule 6).

## Open

None.

## Closed

F-0005 to F-0009 were found on 2026-11-22 by the system-call fuzzer
(`cargo xtask fuzz`, security acceptance P1 item 6), each a denial of
service reachable from an unprivileged user program. F-0010, of the same
kind, was found the same day by CI. F-0011 was found by the second Phase 1
audit (`docs/PHASE1-AUDIT-2.md`, A1), which reproduced it. F-0012 was
found on 2026-11-28 while writing the escape suite (P3-S8, ADR 0047),
and F-0013 and F-0014 the same day by the in-compartment fuzzer's CI
runs. F-0015 is the Phase 3 audit's finding E1 (`docs/PHASE3-AUDIT.md`).
F-0016 was found on 2026-11-29 while designing F-0015's fix. F-0017 to
F-0022 are the second Phase 3 audit's findings G1, G4, G2, G3, G6 and G7
(`docs/PHASE3-AUDIT-2.md`). F-0023 to F-0025 are the third Phase 3
audit's H1, H2 and H3 (`docs/PHASE3-AUDIT-3.md`), and F-0026 to F-0028
the fourth's J1, J2 and J3 (`docs/PHASE3-AUDIT-4.md`).
F-0029 was found on 2026-12-05 by the nightly fuzzing run. F-0030 to
F-0036 are the Phase 3 independent review's findings 1 to 7
(`docs/reviews/phase3-review.md`): F-0030 and F-0031 reproduced on Keel
before they were fixed, F-0032 to F-0035 by undoing their fixes, and
F-0036 (a race) not reproduced.

### F-0036: keel-launch removed an ephemeral root by path, also while it could still change

Found 2026-12-15 by the Phase 3 independent review (finding 7, by reading
only; the least certain of its findings). Not reproduced: it needs
`compartment_wait` to fail with the compartment alive, and a directory
swapped for a symbolic link in the window between a listing and an open.

Cause. `remove_tree` reopened each subdirectory by its full path from
the system's root, without O_NOFOLLOW; keel-launch runs in the system
compartment, where a symbolic link to an absolute path resolves against
the system's root. And it ran also when the wait had failed, with the
compartment not killed.

Fix: no name inside the tree is resolved from the system's root. The
root is opened once with O_NOFOLLOW (a swapped link is ELOOP) and the
kernel empties it through that descriptor (`discard`, ADR 0061, from
P4-S1; the fix first landed as a walk by descriptor, each directory
opened relative to its parent with O_NOFOLLOW, and the discard replaced
the walk when the two met). And the tree is removed only once the
compartment is seen to have ended: a failed wait kills it and waits
again, and if it still cannot be seen to have ended, the tree stays.

Regression tests: none for the race itself, which no test can time.
Every launch's removal runs through this path (`exec.launch`,
`launch.manifest`, phase 4's Wine runs, each checking that its ephemeral
root is gone).

### F-0035: shared nodes changed or locked through a handed descriptor

Found 2026-12-15 by the Phase 3 independent review (finding 6, by reading
only): `fchmod`, and `utimensat` through a descriptor, changed nodes
outside the caller's tree; a node outside it, held only through a handed
descriptor (the console as stdio, a file passed over a socket), had one
lock list for everyone; and any compartment holding a terminal could lock
its settings (TIOCSLCKTRMIOS).

Reproduced on 2026-12-15 by undoing each part of the fix (the old code
paths): `compartment.handed_locks` failed with B seeing A's write lock on
the shared file (exit 50); escfs's `fchmod` of the outside secret
succeeded (check 61); a compartment locked the console's settings
(`tty.lock_settings_system_only`).

Fix:
- `fchmod`, and `utimensat` or any other change through a descriptor
  with an empty path, are EPERM on a node outside the caller's tree, as
  Linux answers a caller that does not own the file.
- Such a node's record locks go on a list of each compartment's own, as
  a frozen node's do (J2, F-0027).
- TIOCSLCKTRMIOS needs the system compartment, Keel's counterpart of
  Linux's CAP_SYS_ADMIN check. Changing a shared terminal's settings
  (TCSETS) stays allowed, as on Linux for any process holding a tty.

Regression tests: `compartment.handed_locks` (two compartments handed
one system file as stdout: one filling its lock cap leaves the other
able to lock it and seeing none of its locks); escfs checks 61 to 63
(fchmod and futimens of its stdin, the outside secret, EPERM);
`tty.lock_settings_system_only`.

### F-0034: a socket kept its maker's compartment; SCM_RIGHTS carried launch handles

Found 2026-12-15 by the Phase 3 independent review (finding 5, by reading
only): a socket handed to a compartment bound its abstract names in its
maker's table, and its received credentials were judged against its
maker's compartment; and a factory, compartment or audit handle could be
sent over a socket, though `spawn` refuses them as stdio.

Reproduced on 2026-12-15 by undoing each part of the fix: a socket made
by the system and bound to an abstract name in a compartment was put in
the system's table, so the compartment's own socket could not reach it
(launchprobe 74); a factory handle travelled over a socket pair
(launchprobe 77).

Fix: an abstract name goes in the binding process's compartment's table
(the socket records which, to remove it there), a received sender's PID
is shown only to a reader in the sender's compartment, and SCM_RIGHTS
refuses launch handles (EPERM, as `spawn` does).

Regression tests: `exec.launch` (launchprobe step 7b: a socket made by
the system, handed to a compartment as stdin and bound there, cannot be
reached by its name from the system, while the compartment's own socket
reaches it; sending the factory over a socket pair is EPERM, an ordinary
descriptor still travels).

### F-0033: socket data calls did not check the handle's rights

Found 2026-12-15 by the Phase 3 independent review (finding 4, by reading
only): a handle restricted to reading could still send (descriptors
included), one restricted to writing could still receive, and one with
neither could shut the socket down. ADR 0027 states the rule; the code
looked the socket up with no right.

Reproduced on 2026-12-15 by undoing the fix: `sendto` through a handle
restricted to reading succeeded (`socket.rights`, check 10).

Fix: sendto and sendmsg need WRITE, recvfrom and recvmsg READ, and
shutdown the right for each direction it shuts, EBADF without, as read
and write already did; checked after ENOTSOCK, so a descriptor that is
not a socket still gets Linux's answer.

Regression test: `socket.rights` (`user/tests/src/bin/sockrights.rs`).

### F-0032: the tmpfs node quota could be passed

Found 2026-12-15 by the Phase 3 independent review (finding 3, with host
probes): links to a node no quota owns cost nothing (195 links to a
device node with a quota of 4, until another quota's creates failed with
ENOSPC), and a quota that took on an unowned file by growing it got
back, on unlinking its names, nodes it had never paid for.

Cause. A name is charged to its node's owner. `link` charged nobody for
an unowned node, and the first growth of an unowned file made the
grower's quota its owner without charging it for the names it already
had.

Fix: a hard link needs the caller's quota to own the node (`link_as`;
EXDEV otherwise, Linux's answer for a link to another filesystem, as each
quota's nodes are here); and a quota taking on a file pays for its names
then (ENOSPC if it has no room for them, and the file stays unowned).

Regression tests: host tests `links_only_to_nodes_the_callers_quota_owns`
and `taking_on_a_file_pays_for_its_names` (the review's two probes, now
expecting the fix; each part of the fix undone fails its test);
`compartment.tmpfs_quota` (a link to the kernel's unowned `/given` is
EXDEV; growing `/given` takes on its name, so 7 new files fit in 8
nodes). Undone, `linkat` to `/given` succeeds (tmpquota check 8) and
taking it on is free (8 new files fit, check 5).

### F-0031: page-cache frames outlived the mappings that paid for them

Found 2026-12-15 by the Phase 3 independent review
(`docs/reviews/phase3-review.md`, finding 2, by reading only), and
reproduced on 2026-12-15 by `compartment.cache_charged` before the fix:
a compartment with a 160-frame memory limit kept one page of a 2 MiB
file mapped and mapped, read and unmapped pages 1 to 255; the cache then
held 256 pages, 255 of them mapped by no one. Its children then read
pages 256 to 511 until the limit ended each; the cache held 339.

Cause. A cached file page left the cache only when no address space
anywhere mapped any part of its file (G7's write-back, F-0022). Each
mapping is charged for the pages it maps, and uncharged when it unmaps
them, so a page unmapped while the file stayed mapped (by the same
process, or by another compartment, as every Wine compartment maps the
same image) stayed in the cache charged to no one. And a fault at the
memory limit made the cached frame before the charge was refused, and
left it there. PR #24 widened this: every read fault on a private file
mapping uses the cache (`PrivateCached`).

Fix: every cached page is mapped somewhere, and so charged.
- A fault charges the address space before it makes the cached frame
  (`AddressSpace::map_file_page`).
- `Layout` notes each file part whose mapping goes (`take_released`):
  unmapped, replaced by MAP_FIXED, or split; a copy-on-write fault notes
  the page whose cached frame it gave up. The VM reports them outside
  the address-space lock (`set_release_hook`), and the file's cached
  pages in that part that no address space maps are written back and
  freed (`shared_write_back_range`, only pages the cache alone holds).
- When an address space stops mapping a file (teardown included), the
  same is done for the whole file, not only when the last mapping
  anywhere goes (`fs::object_mapped`).

Regression tests: `compartment.cache_charged` (at most the one page
still mapped stays cached at each step, and none after the end); the
host test `layouts_report_the_file_parts_they_release`. Each part of the
fix undone fails the boot test: making the frame before the charge leaves 129 pages cached after 128
refused copies; a release hook that does nothing leaves 256 after the
unmaps; write-back only when the last mapping anywhere goes leaves 84
after the children.

### F-0030: a kept pty node opened whichever pty later had its index

Found 2026-12-15 by the Phase 3 independent review
(`docs/reviews/phase3-review.md`, finding 1, the terminal half by
reading), and reproduced on 2026-12-15 by `compartment.pty_kept` before
the fix: compartment A renamed its pty's `/dev/pts/0` to `/keep` and
closed the master; compartment B's next `/dev/ptmx` was given index 0,
unlocked it and typed `secret`; A opened `/keep` and read B's line.

Cause. A `/dev/pts/<n>` node was only a number: `open_slave` looked the
pair up by index in the system-wide table, which reuses the lowest free
index. The master's close removed the node by name, ignoring a failure,
so a node renamed or linked away from `/dev/pts` outlived its pair.

Fix: a pty node opens only the pair that made it, as a Linux devpts
inode points at its own tty. `tty::open` is given the inode being
opened, and a slave opens only if it is its pair's own node (EIO
otherwise, before anything about the pair is touched, so another pair's
node cannot even set its TTY_IO_ERROR). A kept node from a dead pair is
still allocated, so its inode is never a later pair's. The master's close
removes the name only if it still names the pair's own node.

Regression test: `compartment.pty_kept`. On the kernel before the fix
it fails as above (the keeper reads B's line, exit 10).

### F-0029: the HPET clock could jump 42.9 s ahead and then back

Found 2026-12-05 by the nightly security run on f012a94 (run
47517839667, shard 0, seed 760285434672): after 24 minutes the kernel
panicked with "attempt to subtract with overflow" at
`kernel/linux-abi/src/syscall.rs:489`, the slow-call log's
`monotonic_nanos() - start`, so the clock had gone back during a system
call. The same shard-hour on 2026-12-03 (run 47020182054, shard 2) saw a
42,030 ms late wake-up and no other fault. Every CI runner's TSC is not
invariant, so the kernel's clock there is the HPET. Replaying the run's
own seed (760285435483) for 10 minutes passed: the fault follows timing,
not the seed.

Cause. `hpet_counter` read the 64-bit main counter with one 64-bit load.
QEMU before 9.1 accepts only 4-byte accesses to its HPET (`hpet_ram_ops`
in `hw/timer/hpet.c`, v8.2.2, the version on ubuntu-24.04 runners), so it
serves that load as two reads, 0F0h then 0F4h (`flatview_read_continue`
and `memory_access_size` in `system/physmem.c`), each from a fresh
counter value. When the low half rolled over between them, the value was
2^32 counts (42,949.67 ms at QEMU's 10 ns period) ahead, and the next read
went back by as much. The HPET specification warns of this (section
2.4.7: "some platforms may break the 64 bit read into two 32 bit reads").
The 2026-12-03 delay fits one such read: the harness reports a wait
as late by its length less 1 s, and a wait cut short when its run ended
about 80 ms in, read 42,949.67 ms ahead, is reported 42,030 ms late.

Fix: the counter is read as section 2.4.7 says, in 32-bit halves: high,
low, high again, until both high reads agree
(`keel_core::hpet::read_split_counter`).

Regression tests: `hpet::tests` in keel-core, with a counter that runs
on between half reads. Reading low then high without a retry (QEMU's
order) fails all three; dropping the second high read fails two.

### F-0028: a lower tmpfs limit shrank a tree's reservation below its use

Found 2026-12-01 by the fourth Phase 3 audit (J3), with a probe: after a
tree filled 64 MiB, a launch over it asking for 1 MiB cut its
reservation to 1 MiB, and another tree could then reserve the rest: 224
MiB promised with the first tree 63 MiB over its share.

Cause. `tree_quota` resized a tree's reservation to the new launch's
limits without looking at what the tree held.

Fix (ADR 0050, amended): the reservation is never less than what the tree
holds; the lower limit is set first, so the tree cannot grow meanwhile.

Regression test: `compartment.tree_quota_shrink`; with the old resize,
1 MiB is reserved for 16 MiB of files and the test fails.

### F-0027: compartments over one image shared its files' lock lists

Found 2026-12-01 by the fourth Phase 3 audit (J2), with a probe: while A
held 4,096 read locks on a file of an image both compartments were laid
over, B's read lock on it was ENOLCK, and B's F_GETLK reported A's lock.

Cause. The lock table was keyed by inode, and an image's file is one
inode in every tree over it; H3's per-file cap (F-0025) made the shared
list a way for one compartment to refuse another's locks, and F_GETLK a
way to see them.

Fix (ADR 0023, amended): a frozen file's locks are kept in a list per
compartment.

Regression test: `compartment.image_locks`; with one shared list, B sees
A's lock and the test fails.

### F-0026: a process that exited with a shared mapping skipped the write-back

Found 2026-12-01 by the fourth Phase 3 audit (J1), with probes: four
1 MiB windows stayed cached with every mapper gone, and a program copied
through a shared mapping by a child that then exited was ENOEXEC (it
runs on Linux).

Cause. `Drop for AddressSpace` reported that it no longer mapped its
files before freeing its pages, so the write-back saw each page still
held and skipped it; the pages then stayed cached, charged to no one, and
the file's own bytes stayed old.

Fix (ADR 0021, amended): pages first, then the report, as `munmap`; a
page that cannot be written into its file goes back into the cache.

Regression test: `exec.mapped_exit` with `user/tests/mapexec` (also a
conformance program, passing under Linux): with the old order, the copy
is ENOEXEC and 3 pages stay cached.

### F-0025: a record-lock change could hold interrupts off for milliseconds

Found 2026-11-30 by the third Phase 3 audit (H3, low), by reading and the
second audit's timing.

Cause. Every F_SETLK rebuilds its file's list under the one lock table,
with interrupts disabled system-wide, and a compartment's memory limit
allows millions of records at the launch ceiling.

Fix (ADR 0023, amended): at most 4,096 records a file, ENOLCK beyond,
which bounds each call's interrupts-off time.

Regression test: host test `a_file_holds_at_most_its_record_limit`;
without the cap it fails.

### F-0024: a private root added a tmpfs quota with every launch

Found 2026-11-30 by the third Phase 3 audit (H2), with a proof of
concept: three launches with 8 MiB quotas left 24 MiB in one tree, with
nothing reserved for it.

Cause. A private root keeps its files across launches, but each launch's
compartment had a fresh quota and gave its reservation back when it
ended (ADR 0050), so F-0021's guarantee did not hold for a manifest
launched again and again.

Fix (ADR 0050, amended): a tree's quota and reservation are kept with the
tree, by its root node, until the root is freed; every compartment over
the tree charges that one quota.

Regression test: `compartment.private_tree_quota`. With a fresh quota per
launch, the tree holds three quotas and the test fails.

### F-0023: a shared-page write-back copied freed frames into the file

Found 2026-11-30 by the third Phase 3 audit (H1, blocking), with a proof
of concept: 28 of a file's 61 pages came back holding another process's
private memory. A disclosure of memory across compartments and from the
kernel, introduced by F-0022's fix.

Cause. `vm::shared_write_back` collected a file's cached frames under the
cache's lock, dropped it, and then read each frame with no reference of
its own. If it was switched out meanwhile, a second write-back of the
same file (another process mapping and unmapping it) freed those frames,
the allocator gave them to someone else, and the first write-back copied
their new contents into the file. A related hole: a page fault looked a
cached frame up and took its reference only after dropping the lock.

Fix (ADR 0021, amended):
- Each page is checked, read and removed under the cache's lock, inside
  the filesystem's lock, and written into the file before that is let go.
- A fault takes its reference under the cache's lock; a lost race to
  insert a page uses the cached one.
- `read(2)`, `write(2)` and the fault path's file read touch the cached
  pages inside the filesystem's lock, so a write-back cannot put older
  bytes over a newer write.

Regression test: `vm.write_back_race`. `user/tests/wbrace` runs the
audit's probe, with the write-back of its 61-page file paused 1 s where a
timer interrupt could switch it out (a self-test-only hook, ADR 0043).
The file must hold only its own bytes, and no read of an unreferenced
frame may be refused (counted in self-test builds), so the test fails
whether or not the freed frames were given out again. With the old
logic: 61 such reads, and the test fails.

### F-0022: shared file pages were charged to no one after the last unmap

Found 2026-11-29 by the second Phase 3 audit (G7), by reading (low).

Cause. The cache of MAP_SHARED pages (ADR 0021) kept a frame for every
page a mapping had faulted in until the file was truncated or freed.
While mapped, each page was charged to the mapping's address space; once
the last mapping was gone, it was charged to no compartment, beside the
file's own bytes, so a compartment could hold up to its tmpfs quota again
outside its memory limit.

Fix (ADR 0021, amended): when no address space maps a file any more, its
cached pages are written back into the file and freed
(`vm::shared_write_back`).

Regression test: `exec.shared_pages_released`. `sharemap release` maps a
kept file shared, stores into it, unmaps it and sleeps; the cache then
holds none of its pages and the file holds the stores. Without the
write-back, one page stays cached and the test fails.

### F-0021: compartments' tmpfs quotas could overcommit the shared tmpfs

Found 2026-11-29 by the second Phase 3 audit (G6), by reading (low).

Cause. Every compartment's files are in one 256 MiB tmpfs. Each
compartment's quota capped its own use, but nothing capped their sum:
keel-init's launch ceiling allowed one compartment all 256 MiB, and four
default (64 MiB) ones could fill it. Then every other compartment's
writes, and the system tree's, were ENOSPC.

Fix (ADR 0050): a compartment's tmpfs quota is reserved from the shared
tmpfs when it is made, less a 32 MiB and 4,096-node share kept for the
system tree; creation is ENOSPC if it does not fit. The launch ceiling is
lowered to match (224 MiB, 61,440 nodes).

Regression test: `compartment.tmpfs_shares`: 64 MiB quotas fit as many
times as the room allows, then ENOSPC, then fit again once one ends.
Host test: `tmpfs_shares_are_reserved_while_a_compartment_lives`.

### F-0020: /proc snapshots were charged to no compartment

Found 2026-11-29 by the second Phase 3 audit (G3), with a proof of
concept. Children of a compartment limited to 8 MiB, started with a
240 KB command line, held `/proc/self/cmdline` open about 1,100 times:
the system lost 65,919 frames (257 MiB), and the tmpfs every compartment
shares was left with 350 KiB.

Cause. Opening a procfs file copies its contents into a detached tmpfs
node (ADR 0024). Those bytes counted only against the tmpfs's
system-wide cap, not against any compartment's quota or memory limit,
on the assumption that each was a few kilobytes. `cmdline` is up to
`exec::ARG_LIMIT` (256 KiB). Each process's own copy of its command
line, made at exec and copied at every fork, was not counted either.

Fix:
- A snapshot is made with `Fs::create_snapshot`: its bytes and objects
  are kernel memory charged to the opener's compartment (ADR 0048),
  ENOMEM past its limit. They are not the tmpfs's, so no compartment
  can fill the shared tmpfs this way. A snapshot cannot be written
  (EINVAL, as Linux's procfs files without a write operation; open for
  writing was already EACCES, ADR 0024), and truncating it changes
  nothing.
- A process's charge includes its command line and program path, at
  spawn, fork and exec (exec charges the new one before its point of no
  return).

Regression test: `compartment.kernel_memory`'s `cmdline` mode, with the
audit's loop and arguments, also checks that the shared tmpfs grew by
at most 64 KiB and that the system tree can still be written. The
system loses 1,173 frames and the tmpfs grows 0 bytes. With the old
snapshots, it grows 262,588,444 bytes and loses 65,226 frames; with the
snapshot's bytes uncharged, it loses 239,725. Host test:
`a_snapshot_is_kernel_memory_and_cannot_be_written`.

### F-0019: POSIX record locks were charged to no one

Found 2026-11-29 by the second Phase 3 audit (G2), with a proof of
concept. A compartment limited to 8 MiB took 1.2 million one-byte write
locks on memfds and cost the system 12,001 frames (47 MiB). No lock was
refused.

Cause. Each lock is a record in its file's vector in one global table.
Nothing counted the records or charged them, and the number of files a
compartment can lock is bounded only by its descriptors.

Fix (ADR 0048, amended): `keel_core::lock::Locks` counts each owner's
records over every file. Before a change that adds a record, the kernel
charges the owner's total, at 128 bytes a record, to the owner's
compartment. A lock that does not fit is ENOLCK, as Linux answers when
it cannot allocate a lock (`posix_lock_inode`, `fs/locks.c`). The charge
shrinks as records go, and goes with the owner's last record or its exit.
Linux does not charge these to the memory cgroup (`file_lock_cache` has
no `SLAB_ACCOUNT`); Keel's memory limit promises to bound kernel memory
(ADR 0048), so it does.

Regression test: `compartment.kernel_memory`'s `locks` mode, with the
audit's loop. It stops at 1,736 of 2,048 frames and costs the system 668.
With the records charged nothing, it costs 11,825 and fails. Host test:
`records_are_counted_and_growth_can_be_refused`.

### F-0018: sendmsg allocated up to 2 GiB for control data

Found 2026-11-29 by the second Phase 3 audit (G4), by reading the code.

Cause. sendmsg refused only a `msg_controllen` past INT_MAX, then
allocated a zeroed buffer of the caller's length before reading the
control data into it. That buffer was charged to no one, and a large
heap allocation takes its frames without respecting the reserve. Where
they are not there, the allocation fails and the kernel panics (F-0011's
failure mode).

Fix. As Linux v6.12 (`____sys_sendmsg` in `net/socket.c`, whose
`sock_kmalloc` in `net/core/sock.c` refuses a size not below
`optmem_max`, 128 KiB by default in `net/core/net_namespace.c`): a
length of 128 KiB or more is ENOBUFS before anything is allocated or
read. Measured on Linux 6.18, as root and as nobody: with an unreadable
address, 131,071 bytes are EFAULT and 131,072 and up ENOBUFS.

Regression test: `user/tests/scmprobe` (under Linux, `host.scmprobe`,
and on Keel, `exec.socket_messages`) checks both sides of the boundary
and lengths up to `u64::MAX`. With the old check, Keel's run fails
(exit 82: 131,072 bytes were EFAULT).

### F-0017: a closed socket's memory stayed allocated

Found 2026-11-29 by the second Phase 3 audit (G1), with a proof of
concept. A compartment limited to 8 MiB made and closed 400,000 sockets
and cost the system 51,397 frames (200 MiB). Those frames did not come
back.

Cause. ADR 0048's registry of sockets held a weak reference to each, and
removed dead ones only when a compartment was made. A `Weak` keeps the
`Arc`'s allocation (Rust's `std::sync::Weak`: "a Weak reference does
prevent the allocation itself (the backing store) from being
deallocated"). So a closed socket gave its charge back but kept its heap
block, charged to no one. And the heap never gives a small size class's
pages back, so even the purge returned almost nothing.

Fix (ADR 0048, amended):
- The registry is keyed by socket and each socket removes its own entry
  when it drops.
- The purge drops the sockets it looked at outside the registry's lock,
  since a drop now takes it.
- The table of descriptors in flight drops a compartment's entry when its
  count reaches zero.

Regression test: `compartment.kernel_memory`'s `churn` mode. Four
children each make and close 20,000 socket pairs; the system may lose at
most the limit and the margin. It loses 170 frames; without the removal
on drop, 21,797.

### F-0016: a FIFO in a shared image was a channel between compartments

Found 2026-11-29 by reading `fs.freeze` and `fs.layer` while designing
ADR 0048, and confirmed: compartment B read the bytes compartment A wrote
into the same FIFO.

Cause. A read-only image's nodes are shared by every private tree laid
over it (ADR 0046), and a FIFO's pipe was kept by node (ADR 0035). Two
compartments over an image holding a FIFO therefore opened one pipe. Only
whoever prepared the image could put the FIFO there, but nothing else lets
two compartments communicate (SR-2).

Fix (ADR 0049): a FIFO's pipe is kept by compartment and node. Within a
compartment a FIFO behaves as on Linux; two compartments never share its
pipe.

Regression test: `compartment.fifo_per_compartment`. A holds an image's
FIFO open with "secret" in it; B, over the same image, reads end of file
and has a working FIFO of its own. With the pipe kept by node alone, B
reads A's 6 bytes.

### F-0015: kernel memory a compartment's programs held was charged to no one

Found 2026-11-28 by the Phase 3 audit (E1, blocking), with a proof of
concept. A compartment limited to 8 MiB held 3.1 GiB of socket data (15
children, 206 MiB each), and `compartment.under_load` failed.

Cause. A compartment's memory budget counted only user pages and page
tables. The kernel heap holding socket queues and pipe buffers was
charged to no one, and its frames bypassed the user reserve. Driven
further:
- free memory reaches the kernel's reserve;
- every compartment's calls are ENOMEM;
- an allocation that cannot fail panics the kernel (F-0011's failure,
  through an uncharged path).

Writing the fix found two more ways:
- **1-byte writes:** a stream's room counted bytes, not each part's
  bookkeeping. 1-byte writes could hold about 20 MiB per socket, a
  hundred times SO_SNDBUF.
- **Rings:** a socket sent over itself and closed keeps its queue for
  ever (no descriptor garbage collector, ADR 0028), beyond the
  compartment's life, so repeated launches could leak without limit.

Fix (ADR 0048):
- **One limit:** kernel memory held for a compartment's objects is
  charged, in bytes and frame by frame, to the same budget as its user
  pages, so the manifest's one memory limit bounds both. The objects:
  sockets and their queued parts, pipes and their buffers, epoll
  instances and registrations, eventfds.
- **truesize:** a queued part costs its bytes and 768, Linux's measured
  truesize, against SO_SNDBUF as well as the budget.
- **Refusals:** past the budget, each call answers ENOMEM, as Linux's
  accounted allocations do at a memory cgroup's limit.
- **Rings:** the queues of sockets whose compartment has no process left
  are emptied whenever a compartment is made, which frees every ring.

Regression test: `compartment.kernel_memory` runs `user/tests/kmemhog` in
each of five modes in a fresh 8 MiB compartment (1-byte and 4096-byte
stream writes, pipes, datagrams, epoll registrations). Each mode's 4
children fill their kind of object until refused, and each leaves a
ring. Each mode must:
- keep the budget within its limit;
- make the system lose at most the limit and a margin (measured: 753 to
  1921 frames, against 79,506 with charging removed);
- leave another program able to run;
- after the kill and the purge, give back every charge and frame.

Part 2 charged what other limits bounded but the memory limit did not:
- VMAs, three times their tree entry, before each change;
- each thread's kernel stack and FPU page;
- each process's structure and descriptor table;
- pty pairs.

Four more modes (`maps`, `procs`, `threads`, `pty`) test them, and four
more mutations are caught. Left (ADR 0048, "Not yet covered"): PTY_MAX,
64 pairs, is system-wide, so a compartment granted /dev/ptmx can take
them all.

### F-0014: SIGKILL did not end a process waiting with no timeout

Found 2026-11-28 by the second in-compartment fuzzing run (security.yml
on the F-0013 fix). All eight shards stopped within 12 minutes on a run
that did not end within 600 s of SIGKILL. The previous commit's kernel
failed the same way on the same seed (737889220485), so the F-0013 fix
did not cause it; the first run's seeds had not met it.

Finding the call:
- the kernel's own syscall trace (`trace=syscalls`, a test kernel)
  showed the run's last completed call;
- a host replay of the fuzzer's generator found the one that never
  returned: epoll_wait(3, ..., timeout), with a timeout whose low 32
  bits are negative, so no timeout, on an epoll instance with nothing
  ready.

Cause. Keel's SIGKILL asks each thread to exit (`request_exit`), which
wakes a sleeping thread. But the waits in epoll_wait, poll and select,
nanosleep and clock_nanosleep, rt_sigsuspend and a FIFO's open looped
on "a signal pending that the thread does not block, or the thread
interrupted", and SIGKILL is neither. Each saw nothing to stop for and
slept again: the process could not be killed. rt_sigsuspend would have
spun instead, since the wait returns at once once an exit is asked.

On Linux, SIGKILL sets every thread's pending flag (`complete_signal`,
`signal_wake_up(t, 1)`, `kernel/signal.c`), so `signal_pending` holds
and every interruptible or killable wait returns.

Fix: `signal::should_stop` is true for a pending unblocked signal, an
interrupted thread, or a thread asked to exit. Those five waits use it,
and the terminal write loop checks the exit request too. A process that
cannot be killed defeats the native `compartment_kill` and every
compartment limit that relies on ending a compartment.

Regression test: `compartment.kill_waiting` runs `user/tests/waiter` in
each of nine endless waits: epoll_wait, poll and select with no timeout,
a day's nanosleep, sigsuspend, a FIFO's open, an empty pipe's read,
accept, and wait4 for a sleeping child. Each must end by SIGKILL within
a second, status 137. With the old check, epoll, poll, select and the
sleep are not ended, which fills the test's compartment.

### F-0013: a process forked during a compartment's SIGKILL survived it

Found 2026-11-28 by the nightly fuzzer's first in-compartment run
(security.yml, shard 6, seed 737679503508, after 1,390 runs and 2.7
million calls). After the harness killed the fuzzer's compartment, one
process and 31 frames were still there ten minutes later. The seed did
not reproduce it: it depends on timing. `compartment.kill_during_fork`
(below) reproduced it in about half its boots.

Cause. Killing a compartment, or every process in it, sent SIGKILL to
each process in a list taken first. There were two windows:
- **A fork completing during the kill.** Its child was not on the list,
  and nothing killed it. The same held for the native `compartment_kill`
  (keel-launch's way to end an application) and for kill(-1, SIGKILL).
  Linux holds `tasklist_lock` across the walk (`kill_something_info`,
  `kernel/signal.c`), and `copy_process` takes it too, then checks
  `fatal_signal_pending` ("Let kill terminate clone/fork in the middle",
  `kernel/fork.c`).
- **Marking the child after unlocking the process table.** The first
  version of the fix killed such a child just after releasing the table
  lock. Releasing it re-enabled interrupts, so the child could run first
  and fork a grandchild before it was marked. The diagnostics showed this
  exactly: unmarked survivors whose PIDs were just above every PID
  signalled, and whose parents were already dead.

Fix:
- `fork_with` checks, under the process table's lock and after the child
  is in the table, whether the parent has been killed. If so, it kills
  the child before unlocking. `clone_thread` does the same for a new
  thread.
- `process::kill_every` sends SIGKILL to every process of a compartment,
  then lists them again, until no unsignalled one is left. Every fork
  that completes before its parent is signalled is in a later list. Every
  fork that completes after sees the mark.
- It is used by the native `compartment_kill`, kill(-1, SIGKILL) and the
  kernel's tests.

Regression test: `compartment.kill_during_fork` runs `user/tests/forkstorm`,
in which every process forks as fast as it can up to its compartment's
limit of 16. It kills the compartment 40 times, at moments from 2 to
80 ms in, and the compartment must empty within 2 s each time.

### F-0012: linkat(AT_EMPTY_PATH) named a descriptor's file in the caller's tree

Found 2026-11-28 by reading `linkat` while writing the escape suite's
hard-link attempts (ADR 0047); it was not reached from a compartment
before the fix.

Cause. `linkat(fd, "", newdirfd, newpath, AT_EMPTY_PATH)` gave the file
of any descriptor the caller held, needing only the descriptor's STAT
right, a new name wherever the caller could create one. A descriptor can
name a file outside the caller's tree: a file handed to a compartment as
standard input, a file received over a Unix socket, or the console device
(`/dev/console`, standard error of every process the kernel starts). With
a name in its own tree, a compartment could:
- open a file it had been given read-only again for writing, and change
  it outside its tree (a rights escalation, against SR-1);
- give itself a console device node, so any of its processes could open
  the console without being handed it, and a private tree (ADR 0046)
  would keep the node for later launches.

Linux v6.12 refuses the same call (ENOENT) unless the descriptor was
opened with the caller's own credentials or the caller has
CAP_DAC_READ_SEARCH (`fs/namei.c`, `path_init` with LOOKUP_LINKAT_EMPTY).

Fix: Keel keeps no record of who opened a file, so `linkat` refuses an
empty path with AT_EMPTY_PATH and a descriptor (not AT_FDCWD) with ENOENT,
after checking the descriptor is open (EBADF otherwise, as Linux).
Nothing in Keel's programs or the Wine trace uses it.

Regression test: `sec.escape_fs`, `escfs` checks 57 (its standard input,
the read-only secret outside its tree) and 58 (the console). With the
check removed, check 57 fails (the link is made).

### F-0011: user programs could exhaust kernel memory and panic the kernel

Found 2026-11-22 by the second Phase 1 audit, confirmed by running it: a
program mapping single `PROT_NONE` pages at spaced hints made the kernel
panic (`memory allocation of 368 bytes failed`) after about 5.5 million
calls on a 512 MB guest.

Cause. Kernel allocations cannot fail gracefully, and three things let a
program make the kernel allocate without limit:
- VMAs: no cap per address space, and adjacent mappings were never
  merged.
- tmpfs nodes: file bytes were capped, but node count was not (read only,
  not run by the auditor; confirmed here by `fileflood`, which made
  127,643 files before its timeout with the cap removed).
- Page tables for user mappings came from the kernel's frame pool,
  outside the user reserve. This one was found while fixing the others.

Fix (ADR 0011):
- A 65530-VMA cap, Linux's `vm.max_map_count` default, checked before any
  change. Adjacent VMAs with the same rights are merged.
- A 65536-node tmpfs cap.
- File growth through `try_reserve`.
- User page tables taken from the user pool.
- Admission: with only the kernel's reserve free, every call except
  `close`, `munmap`, `brk` and `exit` returns ENOMEM.

The same change fixes audit item A2: `mmap(NULL)` now searches below its
last placement instead of walking every VMA with interrupts off.

Regression tests: `limits.map_count` (the proof of concept),
`limits.map_null_preemptible`, `limits.tmpfs_nodes` and
`limits.reserve_admission`. Each fails with its protection removed. Host
tests in `keel-core` cover the cap, merging and the search cache.

### F-0010: getrandom read a clock device for every 256 bytes

Found 2026-11-22 by CI, not by the fuzzer: `sched.syscall_preemptible`
failed on 5 of 6 pushes to the working branch under KVM (GitHub-hosted
runner, Intel model 0xAD), always the same way: `longcall` (one 128 MiB
getrandom) did not finish within 15 s, while the ticker thread kept
running normally (about 2,490 ticks), so preemption (F-0008) was not
the problem. Under QEMU TCG locally the same call took 4.3 s. These CI
failures went unnoticed for several pushes because CI was not checked
after each one.

Cause. `getrandom` drew from the generator once per 256-byte chunk
(524,288 draws for 128 MiB), and every draw read the monotonic clock to
decide whether 60 s had passed since the last reseed. Each clock read
ran CPUID twice (to ask whether the TSC is invariant), and CPUID always
causes a VM exit (Intel SDM Vol. 3, section 28.1.2). QEMU's `-cpu host`
also hides invariant TSC by default (QEMU 8.2.2 `target/i386/cpu.c`:
`unmigratable_flags = CPUID_APM_INVTSC`, `migratable` defaults to true),
so the clock fell back to the HPET, an emulated device whose every read
is a further exit to QEMU. On a nested-virtualization runner that is
about 1.5 million expensive exits for one system call. A Windows program
asking for random bytes in a loop would have been just as slow on any
virtual machine.

Fix, following Linux v6.12 `drivers/char/random.c`:
- `hal::random` checks the reseed interval in timer ticks
  (`time::ticks()`, an in-memory counter), as Linux uses jiffies; no
  random-number request touches a clock device.
- `getrandom` takes one `keel_core::rng::Stream` per call (keyed with
  fresh generator output under the lock once, as `get_random_bytes_user`
  does with `crng_make_state`) and fills every chunk from it without the
  lock.
- `time::monotonic_nanos` decides once at boot whether to use the TSC
  instead of running CPUID on every read.

Regression test: `random.one_draw_per_getrandom` counts generator draws
while `longcall` runs: 5 with the fix (loading the program draws a few
for address randomization), 524,293 with the per-chunk draw restored,
which makes the test fail. Host tests cover `Stream` (needs a seed, no
keystream byte given out twice, block number split over counter and
nonce). Under TCG `longcall` went from 4.3 s to 3.5 s; the KVM result is
whatever the next CI run shows.

### F-0009: kernel address space for heap pages and stacks was never reused

- Found: free frames after the first one-hour fuzz session were 120 below
  their starting count. Per-run counters showed every address space freed
  and the heap's pages flat; the missing frames were new kernel page
  tables.
- Problem: the kernel heap's page source and the kernel-stack allocator
  were bump pointers that never reused address space (a known Phase 1
  shortcut, listed under P1-T5). read(2) and write(2) allocate a 4 KiB
  buffer per call, which used 8 KiB (with its guard page) of the 64 GiB
  heap region for good: about 8.4 million calls, seconds of work on real
  hardware, would exhaust it, after which every kernel allocation fails
  (a kernel panic). Every thread likewise used 68 KiB of the stack region
  for good (about a million threads). On the way, each new 2 MiB of
  address space left a page-table frame behind.
- Fix: `hal::va::VaRanges`: a bump pointer plus a fixed-size list of
  freed ranges (1024; it may not allocate, as it runs under the heap
  lock), best-fit reuse, merging of neighbours, and return of a top-most
  range to the bump pointer. Every allocation keeps an unmapped guard page
  after it; kernel stacks also keep one below (the region's first page is
  never mapped). The heap and the kernel stacks each use one. Kernel page
  tables are now bounded by the peak of live allocations.
- Regression tests: `heap.va_reused` (100,000 page-sized allocations,
  each freed: heap address space unchanged; 800,000 KiB with reuse
  disabled), `sched.stack_va_reused` (300 threads: stack space unchanged;
  20 MB with reuse disabled), host tests `va_ranges_reuse_freed_space` (a
  million allocate/free cycles) and `va_ranges_merge_and_respect_the_end`.

### F-0008: system calls ran with interrupts disabled

- Problem: `exception_dispatch` is entered with interrupts off and called
  the system-call handler directly, so every call ran to completion with
  no timer tick. One 2 GiB `getrandom` (the MAX_RW_COUNT cap, as on
  Linux) took 70 s under QEMU's emulator with every other thread stopped,
  and any long call stalled the whole machine. Present since P1-T10.
- Fix: `hal::syscall::dispatch` enables interrupts for the handler and
  disables them before the exit path, as Linux does. Safe because every
  kernel lock is an `IrqMutex` (interrupts off while held), so nothing is
  preempted holding a lock (docs/locking.md).
- Regression test: `sched.syscall_preemptible`: a kernel thread counting
  5 ms sleeps keeps running while `user/tests/longcall` is inside one
  128 MiB getrandom (724 ticks in 4 s; 2 ticks with the fix removed).

### F-0007: one program could take every free frame

- Problem: demand-zero and copy-on-write faults allocated from the same
  pool as the kernel, with no floor. A program writing into a huge
  mapping drove free frames to 0, leaving the kernel without memory for
  page tables, its heap or stacks.
- Fix: user page allocations (`memory::allocate_zeroed_user`) fail once
  only the kernel reserve is free (1/16 of memory, 16 MiB to 256 MiB); the
  access then gets EFAULT or ends the program with SIGSEGV status. The
  first refusal is logged. Interim floor until per-compartment memory
  limits (SR-8, P3-S4).
- Regression test: `memory.user_reserve` (raises the reserve above the
  free count: a user frame is refused, a kernel frame is not); fails with
  the check removed. Fuzz sessions now end with free frames back at their
  starting count.

### F-0006: munmap and mprotect took time in proportion to the range

- Problem: `AddressSpace::unmap_pages` and `protect` visited every page
  of the affected range. A reservation can be terabytes, so one munmap or
  mprotect over it kept the kernel busy for hours (the first fuzz session
  stopped in `unmap_pages`).
- Fix: `keel_core::paging::next_present_small` finds the next present
  page, skipping the whole span of an absent table entry; both loops visit
  only present pages and the parked PROT_NONE frames in the range.
- Regression tests: `vm.huge_range_fast` (mprotect twice and munmap an
  empty 64 TiB reservation: 0 ms; the old loop needs 2^34 steps) and the
  host test `next_present_small_skips_empty_spans`.

### F-0005: the unknown-syscall log grew without limit

- Problem: the first call of each unimplemented number was logged and
  the number kept in a `BTreeSet`. With 64-bit numbers a program could add
  an entry, and a serial line, per call: unbounded kernel memory and a
  flooded serial line.
- Fix: a fixed 512-bit bitmap for numbers in the table; numbers outside
  it are logged once in all.
- Regression test: `syscall.log_bounded` (1000 distinct out-of-range
  numbers add at most one line); fails with the old behaviour restored.

### F-0004: a user write to the console could freeze the kernel

- Found: 2026-11-22, the intermittent phase-1 test timeout (2 in about
  60 full runs). Located with the QEMU register snapshot added for it:
  RIP in `console::_print`, spinning on the framebuffer console's lock,
  RFLAGS 0x2 (interrupts off), not halted.
- Problem: the console locks (SERIAL, FRAMEBUFFER) were plain spinlocks.
  A kernel thread printing with interrupts on (the echo thread, or the
  boot thread) could be preempted while holding one; a system call,
  which runs with interrupts off, then writing to /dev/console spun on it
  forever, and with interrupts off the timer could never switch back to
  the holder. Any program writing to the console while the kernel was
  printing could freeze the whole machine: a denial of service reachable
  from user mode. Present since the console became writable from user
  mode (P1-T13); timing made it rare.
- Fix: both console locks, and the interrupt-routing lock, are
  `IrqMutex`es, which keep interrupts off while held, so a holder is
  never preempted. `sync.rs` states the rule: any lock that code with
  interrupts off may take must be an `IrqMutex`.
- Regression test: `console.lock_disables_interrupts` (records the
  interrupt flag from inside a print); checked to fail with the old
  console code.

### F-0003: a context switch undid `with_address_space`

- Found: 2026-11-22, from an intermittent failure of the `smap` scenario
  after KASLR changed boot timing (P1-S5). In code since P1-T9.
- Problem: `vm::with_address_space` loaded another address space's CR3
  directly. If the thread was preempted inside it, the scheduler restored
  the thread's own recorded space (the kernel's tables, for a kernel
  thread), so the rest of the work ran without the borrowed mappings: the
  ELF loader could fail with a spurious EFAULT, and the SMAP scenario saw
  a not-present page. It also always returned to the kernel's tables, even
  for a caller running in a process. Impact: reliability; no access to
  the wrong address space was possible (the fallback tables map no user
  memory).
- Fix: `sched::swap_space` makes the borrowed space the thread's recorded
  space for the duration and restores the previous one afterwards.
- Regression test: `vm.borrowed_space_survives_switch` (sleeps and yields
  inside the borrowed space, then reads it back); checked to fail with the
  old code.

### F-0002: mprotect(PROT_NONE) left populated pages readable

- Found: 2026-11-22, while checking the page tables for L1TF (P1-S4), in
  code committed with P1-T9 (not in any release).
- Problem: `AddressSpace::protect` rewrote present pages with the new
  rights, and a page with no rights at all still became a present,
  user-readable page. Memory made PROT_NONE after it was touched (guard
  pages, freed allocator pages, Wine's reserved ranges) stayed readable
  by the process and by the kernel's user copies. Confirmed with a test:
  write(2) from such a page returned its bytes instead of EFAULT.
- Fix: PROT_NONE removes the page-table entry entirely (it becomes zero)
  and keeps the frame in a per-address-space table; raising the
  protection maps it back; munmap, MAP_FIXED, fork and teardown handle the
  parked frames. Because the entry is zero rather than "not present with
  an address", this also satisfies the L1TF rule in SR-15.
- Regression tests: `user/tests/syscalls` checks "a PROT_NONE mapping
  refuses kernel reads (EFAULT)", passing under Linux and checked to fail
  on Keel before the fix; in-kernel `vm.prot_none_hides_pages`,
  `vm.prot_none_frames_returned`, `l1tf.no_stale_entries`.

### F-0001: kernel handlers ran with RFLAGS.AC from user mode (SMAP bypass)

- Found: 2026-11-22, during review of the P1-T10 entry code, before the
  code was committed or released.
- Problem: interrupt and exception delivery clears TF, VM, RF, NT and,
  for interrupt gates, IF, but not AC (Intel SDM Vol. 3 section
  7.12.1.3), and user code can set AC with POPF. A user thread that set
  AC and then took a timer interrupt or fault ran the kernel handler
  with AC = 1, which disables SMAP for explicit supervisor accesses (SDM
  Vol. 3 section 5.6). SYSCALL was not affected: IA32_FMASK clears AC.
- Fix: every handler starts with `push 2; popfq` (AC, DF, TF, IOPL, NT
  cleared) in `kernel/hal/src/arch/x86_64/entry.rs`.
- Regression test: `user.ac_cleared_on_entry` (user program sets AC,
  then faults; the handler's RFLAGS must have AC = 0). Checked to fail
  with the fix removed.
