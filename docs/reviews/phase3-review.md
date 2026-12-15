# Phase 3 independent security review

- **Reviewed commit:** `3019ffb` (the commit named in the request). `main` has
  since moved to `030a93a` (PR #25); between the two, the only change under
  `kernel/` or `user/` is `kernel/keel-kernel/src/selftest.rs`, so every line
  number below is the same on both.
- **Scope:** section 3 of the spec: `kernel/hal` and the syscall handlers added
  in Phase 3 (P3-S1 to P3-S9), against the security model: a compartment starts
  with no authority, and cannot read, change, watch or control another, or get
  around its limits.
- **Rule of this review:** nothing was fixed. This file is the only change.
- **Read first:** `docs/PHASE3-AUDIT.md`, `-2`, `-3`, `-4`, and
  `docs/SECURITY-FINDINGS.md`. Findings F-0001 to F-0029 and the accepted gaps
  are not repeated here (the list I worked from is in "Not reported" below).

## Summary

| # | Severity | Finding | How it was established |
|---|----------|---------|------------------------|
| 1 | High | A kept `/dev/pts/N` node opens whichever pty later has index N, in any compartment | File-system half run as a host test; terminal half by reading |
| 2 | High | Page-cache frames that no compartment is charged for | By reading only |
| 3 | Medium | The tmpfs node quota can be passed, and refunded for nodes never paid | Run as host tests |
| 4 | Medium | Socket data calls do not check the handle's READ or WRITE right | By reading only |
| 5 | Low | A socket carries its maker's compartment; SCM_RIGHTS passes launch handles | By reading only |
| 6 | Low | Metadata, locks and terminal settings on a node shared through a handed descriptor | By reading only |
| 7 | Low | `keel-launch` deletes an ephemeral root by path, also when the wait failed | By reading only |

Severity is my proposal: **High** means one compartment reaches another's data
or passes a limit by a large amount with only the authority a normal manifest
gives; **Medium** means a stated guarantee is broken but with a bound or a
precondition (the `full` profile, a restricted handle); **Low** means a
weakness that needs an unusual setup or leaks little.

**No kernel-level reproduction was possible.** The container this review ran in
has no QEMU, so `cargo xtask test` and the escape suite were not run. "By
reading only" means exactly that: I traced the code and believe the steps
work, but nobody has seen them run. Each of those findings gives the steps a
test would take.

## Commands run

All from the repository root at `3019ffb`, on Linux (they work the same from a
Windows checkout in PowerShell, as the crate is host-testable):

```
cargo test --locked --offline -p keel-core --lib vfs::
```

Result: 37 passed, 0 failed (the existing tests, unchanged).

```
cargo test --locked --offline -p keel-core --lib probe_ -- --nocapture
```

Result: 4 passed. These are four probe tests I appended to a **scratch copy**
of `kernel/core/src/vfs.rs` in a throwaway worktree, not to the repository.
Their source is in the appendix, so they can be pasted into the `tests` module
of that file and run with the same command.

Nothing else was run: no `cargo xtask`, no clippy, no fuzzers, no QEMU.

---

## Finding 1 (High): a kept pty node opens another compartment's pty

**Where**

- `kernel/linux-abi/src/tty.rs:357-375` (`open_slave`): looks the pty up by
  index in the global `PTYS` table. No check of compartment, and nothing that
  ties the node to the pair it was made for.
- `kernel/linux-abi/src/tty.rs:313-354` (`new_pty`): reuses the lowest dead
  index (`position(|w| w.strong_count() == 0)`), and makes the node
  `Device::Pts(index)` in the opener's `/dev/pts` (line 349).
- `kernel/linux-abi/src/tty.rs:253-270` (`Drop for TtyOpen`, master end):
  removes the node by **name** (`fs.unlink(dir, "<index>")`) and ignores the
  result (line 268).
- `kernel/linux-abi/src/syscall.rs:1551-1553` (`openat`): any node of kind
  `Device` goes to `tty::open(device, flags)`, wherever in the tree it is.
- `kernel/core/src/vfs.rs:1074` (`rename`) and `:968` (`link`): neither
  refuses a device node. `kernel/linux-abi/src/fscalls.rs:554` (`renameat2`)
  adds no check. `rename` is in the default profile
  (`kernel/core/src/profile.rs`); `link` needs the `full` profile.

**What goes wrong**

The node for a pty is only a number. If a compartment moves the node out of
`/dev/pts` before closing the master, the unlink on close fails with ENOENT,
silently, and the compartment keeps a node that says "pty N". The index is
system-wide and reused. When any other process, in any compartment or the
system, next opens `/dev/ptmx` and is given index N, the kept node opens
**that** pty's slave.

**Reproduce** (needs a compartment granted the `ptmx` device; default profile
is enough)

Compartment A:

1. `m = open("/dev/ptmx", O_RDWR)`; `ioctl(m, TIOCGPTN, &n)`.
2. `rename("/dev/pts/<n>", "/keep")`.
3. `close(m)`. The pair is gone, index `n` is free, `/keep` remains.

Compartment B (or a system process):

4. `open("/dev/ptmx")`. It gets the lowest free index, `n`. It unlocks with
   `TIOCSPTLCK` and starts using the pty (a shell, a password prompt).

Compartment A again:

5. `s = open("/keep", O_RDWR)`. `open_slave(n)` finds B's pair, which is
   unlocked and has a live master, and returns its slave.
6. `read(s)` takes input B's master wrote for B's own slave; `write(s)` shows
   up as output on B's master; `TCSETS` changes B's line settings.

Before step 4's unlock, each attempt at step 5 fails with EIO but also sets
`slave_io_error = true` on B's pair (line 368), so A can disturb B even while
locked.

With a private (kept) root (ADR 0054) the node survives across launches, so a
program can keep a set of them for later.

**Evidence**

Steps 2 and 3 at the file-system level are probe 3 in the appendix:
`rename` succeeds, the master-close unlink returns `Err(ENOENT)`, and the kept
node is still `Device(Pts(3))`; the hard-link variant behaves the same. Steps 4
to 6 were established by reading `open_slave`, which has no other condition
than the two shown. The escape suite (`user/sectests/src/bin/escfs.rs:105-106`)
tries `/dev/ptmx` and `/dev/pts/0` by name only, so it would not catch this.

Linux does not have this problem because a devpts inode points at its own tty
object, not at a number that is looked up again.

---

## Finding 2 (High): page-cache frames charged to no one

This reopens what G7 / F-0022 closed, by two routes. PR #24 widened it: before,
only shared mappings used the cache; now every read fault on a private file
mapping does (`FaultAction::PrivateCached`, `kernel/core/src/vm.rs:615`).

**Where**

- `kernel/hal/src/vm.rs:898-913` (`map_file_page`): calls `shared_frame`
  (which allocates the frame and inserts it in `SHARED_PAGES`, lines 365-401)
  **before** `inner.account.charge(1)` (line 910). When the charge is refused,
  only the caller's reference is released (line 911); the cache keeps its own.
- `kernel/hal/src/vm.rs:728-749` (`unmap_pages`): drops the mapping's
  reference and its charge. The cache's reference stays.
- `kernel/linux-abi/src/fs.rs:148-203` (`object_mapped`): frames leave the
  cache only when the global `MAPPED` count for the **file** reaches zero,
  that is, when no address space anywhere maps any part of it.
- `kernel/core/src/vm.rs:250-267` (`Layout::count_object`): a space reports a
  file unmapped only when its last mapping of that file goes.

**What goes wrong**

A cached frame is real memory, counted against a compartment only while that
compartment has it mapped. Two ways to leave frames in the cache with nobody
paying:

(a) *Unmap but stay mapped elsewhere.* Keep one page of a file mapped. Map the
rest, read one byte of each page, unmap it. Each page is charged while mapped
and uncharged on unmap, but stays cached because the file is still mapped.
A second route to the same result needs no cooperation: the file is mapped by
another compartment (every Wine compartment maps the same image files).

(b) *At the limit.* Once the compartment is at its memory limit, each further
read fault on a new file page allocates and caches a frame, then fails the
charge. The fault fails (SIGSEGV or SIGBUS, which the program can catch), and
the frame stays.

**Bound.** One frame per page of every file the compartment can open for
reading, held for as long as a mapping of that file exists anywhere. For a Wine
compartment that is the image (264.4 MiB by ADR 0053's figure) plus its prefix
(about 272 MiB) plus whatever it writes into its own tmpfs quota, all outside
its memory limit. Several compartments can each do this to different files.
This is a different thing from the accepted "tmpfs data is not in the memory
limit" (ADR 0050): that data is counted by the tmpfs quota; these frames are a
second copy counted by nothing.

**Reproduce** (default profile: `open`, `mmap`, `munmap` only)

1. `fd = open(big_file, O_RDONLY)`; `keep = mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0)`.
2. For each further page `i`: `p = mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, i*4096)`;
   read `*p`; `munmap(p, 4096)`.
3. Watch the compartment's memory use in `/proc` or through the launch
   handle: it stays near one page. Watch free frames system-wide: they fall by
   the size of the file.
4. Repeat for each readable file until the system is out of frames.

For (b): fill the memory limit with anonymous pages, install a SIGSEGV
handler that skips the faulting access, then touch file pages.

**Evidence:** reading only. I did not run this.

**Answer to the question in the request** (private file mappings sharing the
cached frame): each mapper is charged one frame per page it has mapped, so a
page mapped by five compartments is charged five times, which errs on the safe
side. I found no way for one compartment to see another's writes through the
shared frame: a frozen file cannot be opened for writing, mapped shared and
writable, or truncated; `protect` and the copy-on-write path never make the
cached frame writable in a private mapping (a write fault copies, and takes a
frame over only when its reference count is 1, which a cached frame's never
is). The defect is the accounting above, not visibility.

---

## Finding 3 (Medium): the tmpfs node quota can be passed

**Where**

- `kernel/core/src/vfs.rs:968-990` (`link`): a new name is charged to
  `node.owner`. For a node with no owner the name costs a global slot and no
  quota.
- `kernel/core/src/vfs.rs:865-874` (`create_device_mode`): device nodes have
  no owner. So do nodes the launcher or the boot image made (`create_file`
  with no quota).
- `kernel/core/src/vfs.rs:1003-1028` (`detach`): removing a name gives a slot
  back to `node.owner` as it is **at that moment**.
- `kernel/core/src/vfs.rs:1430-1432` (`resize_to`): the first growth of an
  unowned file sets `node.owner = quota.cloned()`, without charging that quota
  for the node's existing names.
- `kernel/linux-abi/src/fscalls.rs:622-655` (`linkat`): no check of its own.

**What goes wrong**

(a) *Free links.* Hard links to any unowned node in the tree (`/dev/null` is
one in every compartment) cost the compartment nothing, until the global node
limit is reached. Then every other compartment's creates fail with ENOSPC
although their own quotas are untouched. ADR 0050 says a compartment's tmpfs
use is bounded by its quota; this is not.

(b) *Refund for what was never paid.* Give an unowned, unfrozen file extra
links, grow it by one byte (it becomes the quota's), then unlink the links:
each unlink returns a node to the quota that the quota never paid. The quota's
count falls below what the compartment really holds, and it can create that
many nodes past its limit. Without `link` the same works once per unowned
file: grow it, unlink it, gain one node.

**Reproduce**

(a) needs `link`/`linkat`, so the `full` profile:
`for i in 0..: linkat(AT_FDCWD, "/dev/null", AT_FDCWD, "/tmp/l<i>", 0)` until
ENOSPC; then create a file in another compartment: ENOSPC.

(b) single-node form, default profile: for a writable file the launcher put in
the root, `write` one byte past its end, then `unlink` it.

**Evidence:** probes 1 and 2 in the appendix, run on the host.

- Probe 1: with a file-system limit of 200 nodes and a quota of 4, 195 links to
  a `create_device` node succeeded; the quota still showed 1 node used; a
  create under a different, empty quota returned `Err(ENOSPC)`.
- Probe 2: the quota's node count went from 4 to 0 while its 4 files still
  existed, and 4 more nodes were created past the limit of 4.

---

## Finding 4 (Medium): socket data calls ignore the handle's rights

**Where**

- `kernel/linux-abi/src/socket.rs:547-552` (`socket_of`): fetches the handle
  with `Rights::NONE`. Its own comment (lines 545-546) says "the data calls
  check READ and WRITE as read and write do".
- `kernel/linux-abi/src/socket.rs:1869` (`sendto`), `:1897` (`recvfrom`),
  `:1961` (`sendmsg`), `:1997` (`recvmsg`), `:1137` (`shutdown`): all go
  through `socket_of` and check no right afterwards.
- `docs/adr/0027-*.md` lines 36-38 state the rule the code does not follow.

**What goes wrong**

`read` and `write` on a socket check READ and WRITE. The socket calls do not.
A handle that was restricted (duplicated with fewer rights, or handed over
after a restrict) to read-only can still send, including descriptors over
SCM_RIGHTS; a write-only one can still receive; one with neither can shut the
socket down. This breaks SR-1 (a handle's rights bound what it can do) for
sockets.

**Reproduce**

1. `socketpair(AF_UNIX, SOCK_STREAM, 0, sv)`.
2. Make a copy of `sv[0]` with only READ (the native restrict/duplicate call).
3. `write(copy, "x", 1)` fails with EBADF, as it should.
4. `sendto(copy, "x", 1, 0, NULL, 0)` succeeds. `sv[1]` reads `x`.

**Evidence:** reading only. Severity is Medium and not High because it needs a
handle whose rights someone chose to reduce; ordinary socket handles have both
rights.

---

## Finding 5 (Low): a socket carries its maker's compartment

**Where**

- `kernel/linux-abi/src/socket.rs:697` (`autobind`) and `:734` (`bind`): the
  abstract name is keyed by `s.compartment`, the compartment of the process
  that **made** the socket. `find` (line 826) uses the caller's.
- `kernel/linux-abi/src/socket.rs:1733`, `:1818`: `ucred_of(…, s.compartment)`
  decides whether a peer's PID is shown, again by the socket's maker.
- `kernel/linux-abi/src/socket.rs:1177-1207` (`ancillary`): SCM_RIGHTS accepts
  any handle, including Factory, Compartment and Audit handles.
  `kernel/linux-abi/src/native.rs:353-358` (`spawn`) refuses those three as a
  child's stdio, and ADR 0045 says the audit handle "cannot reach a
  compartment", but a socket passes them.

**What goes wrong**

A socket made by the system (or by compartment A) and handed to compartment B
as stdio or over SCM_RIGHTS stays in its maker's world: an unbound one that B
binds to an abstract name lands in the maker's name table, where B could
squat a name the maker's side connects to; SO_PEERCRED / SCM_CREDENTIALS on it
show PIDs of the maker's compartment. And a launcher that shares any Unix
socket with a compartment can send it a launch handle by accident, with
nothing in the kernel stopping it.

**Reproduce**

1. A system process makes `socket(AF_UNIX, SOCK_DGRAM, 0)`, does not bind it,
   and spawns a compartment with it as fd 3.
2. In the compartment: `bind(3, "\0name", …)`.
3. In the system: `connect` to `"\0name"` succeeds; the same connect from a
   socket made inside the compartment fails with ECONNREFUSED.

**Evidence:** reading only. Low because the launcher has to hand over such a
socket first; `keel-launch` today hands over only its client's stdio.

---

## Finding 6 (Low): acting on a shared node through a handed descriptor

The usual shared node is the console, which every launched program gets as
stdio (`user/keel-launch/src/main.rs:355`).

**Where and what**

- `kernel/linux-abi/src/fscalls.rs:706-710` (`fchmod`) and `:764-768`
  (`utimensat` with a descriptor and no path): need only the STAT right and
  change the node itself. A compartment can change the mode and times of a
  node outside its tree; another compartment holding the same node sees the
  change with `fstat`. Both calls need the `full` profile. This is a covert
  channel and a "change" of something not its own.
- `kernel/linux-abi/src/fscalls.rs:888-891` (`lock_file`) and `:1058`
  (`record_lock`): only frozen nodes get a per-compartment lock list (the fix
  for J2). A non-frozen node shared by descriptor has one list for everyone.
  One compartment can hold a write lock the other sees with F_GETLK (a
  channel), block the other's F_SETLKW, and fill the 4096-record cap
  (`FILE_RECORD_LIMIT`) so the other's locks fail with ENOLCK. `fcntl` lock
  commands are in the default profile.
- `kernel/linux-abi/src/tty.rs:502` (`check_change`) with `:1417`
  (`TIOCSLCKTRMIOS`) and the `TCSETS`, `TCFLSH`, `TIOCSWINSZ` arms: on a
  terminal that is not the caller's controlling terminal the check returns Ok,
  and Linux's CAP_SYS_ADMIN test for locking termios has no counterpart. A
  compartment holding the console can change or lock its settings for
  everyone. The default profile allows only `TIOCGWINSZ`, so this too needs
  `full`.

**Reproduce (locks, default profile)**

Two compartments launched from the same console. In A:
`fcntl(0, F_SETLK, {F_WRLCK, start 0, len 1})`. In B:
`fcntl(0, F_GETLK, {F_WRLCK, 0, 1})` returns `l_type = F_WRLCK`. A sets and
clears it to send bits.

**Evidence:** reading only. Low: it needs a node both sides hold, and what
leaks is a signalling channel, not data.

---

## Finding 7 (Low): `keel-launch` deletes an ephemeral root by path

**Where**

- `user/keel-launch/src/main.rs:145-200` (`remove_tree`): walks the tree by
  path string, opening each child directory by name (line 179). It runs in the
  system compartment, where an absolute symbolic link resolves against the
  system root.
- `user/keel-launch/src/main.rs:415-436` (`launch`): `remove_tree` runs at
  line 431 also when `compartment_wait` at line 415 returned an error. On that
  path the compartment is not killed first.

**What goes wrong**

If the wait fails while the compartment is alive, the launcher is deleting a
tree that a hostile program is still changing. Swapping a directory for a
symbolic link to an absolute path between the launcher's listing and its open
would make the launcher delete under that path in the system's tree. `remove_tree`
removes each entry with `unlinkat` on the directory's descriptor, which does
not follow a link, and only on EISDIR reopens the child by its full path with
`O_DIRECTORY` and no `O_NOFOLLOW` (line 147); that reopen is the window. After
a clean exit nothing is left running to race it, so the exposure is the error
path. Closing the compartment handle (line 427) does not end the compartment
(ADR 0040 gives `compartment_kill` for that), and `launch` never calls it.

**Reproduce**

Not shown end to end. It needs `compartment_wait` to fail with the compartment
alive (for example an interrupted wait), and a program inside that loops
`rename`-ing a directory and a symbolic link `→ /var` over the same name.

**Evidence:** reading only, and the least certain finding here.

---

## Notes (not findings)

- **Write-back under memory pressure.** `object_mapped` puts a page back in the
  cache when the write fails (`fs.rs`, `put_back`). If the file is then frozen
  by `layer`, the cache could hold newer bytes than the file. I could not make
  a full sequence out of this; worth a look when finding 2 is fixed.
- **Audit log rollover.** The log keeps 1024 records and a compartment may add
  about one per second after a burst of 32 (`kernel/core/src/audit.rs`). A
  compartment can push another's records out in about 17 minutes. Since
  nothing consumes the log yet (accepted), this only matters later.
- **epoll.** `epoll_wait` copies to user memory while holding the epoll's
  interrupts-off lock (`kernel/linux-abi/src/epoll.rs`). Not an isolation
  problem; it is a latency one.
- **Sockets made by the system** charge the system's budget even when handed
  to a compartment (same root cause as finding 5).

## Checked and found correct

- **Symbolic links in images (PR #22, ADR 0053).** `Fs::unpack`
  (`vfs.rs:1853-1893`) makes parents with `step`, never following a link, and
  stores link targets as written. Probe 4 unpacked links with absolute
  targets, `..` chains past the root, a self-loop, and an entry named through
  a link (refused with ENOTDIR), then froze and layered the image. `resolve`,
  `create_parent` and `resolve_for_write` never left the root from either the
  image or the private tree; the loop gave ELOOP. **I found no target that
  leads out of a compartment's root.**
- **Private file mappings (PR #24).** No cross-compartment visibility; see the
  end of finding 2.
- **Launch path (`native.rs`, ADR 0040).** Factory rights and ceilings, the
  AUDIT right existing only on the root factory, rights intersecting on
  duplicate (`kernel/core/src/handle.rs`), `spawn` refusing launch handles as
  stdio, `grant_device`, and `layer` freezing its source: no defect found.
- **Audit log access (ADR 0045).** Read needs the AUDIT right; a compartment
  cannot obtain it through any native call I read. (Finding 5 notes the one
  route that depends on the launcher: SCM_RIGHTS.)
- **Budget, Quota, Share, `tree_quota`, `lock.rs`.** Charge and release pair
  up on every path I traced; range arithmetic in `lock.rs` does not overflow.
- **`epoll.rs`, `procfs.rs`.** No defect. procfs shows only the caller's
  compartment.

## Not read, not run

- No QEMU: no `cargo xtask test`, no escape suite, no kernel-level run of any
  finding.
- In `kernel/hal`, only `vm.rs` was read in full. The rest of the crate
  (interrupt entry, paging, memory allocator, SMP, the user-copy assembly) was
  not re-read; the earlier audits covered it and PRs #17 to #24 did not change
  the assembly.
- In `kernel/linux-abi/src`: `socket.rs`, `epoll.rs`, `tty.rs`, `procfs.rs`,
  `fscalls.rs`, `native.rs`, `audit.rs` were read in full; `syscall.rs` only
  for `openat`, `mmap`, `ftruncate` and the dispatch table; `process.rs`,
  `signal.rs`, `exec.rs`, `ready.rs` and job control were not read.
- PRs #17 to #24 were covered through the files above, not diff by diff.

## Not reported (known or accepted)

Overcommit of memory limits; the system-wide pty count; tmpfs data outside the
memory limit; boot-chain signing; futex polling; exec holding two charges;
copy-up through a descriptor returning EROFS; private trees keeping their
reservation; executing a file while a shared mapping changes it; `mremap` and
shared anonymous memory unsupported; truncated pages staying mapped; the audit
log not being consumed and EBADF refusals not recorded; F-0001 to F-0029.

## Appendix: probe tests

Paste into the `tests` module of `kernel/core/src/vfs.rs` (they use that
module's existing `quota` and `entry` helpers) and run:

```
cargo test --locked --offline -p keel-core --lib probe_ -- --nocapture
```

```rust
#[test]
fn probe_links_to_an_unowned_node_cost_no_quota() {
    let mut fs = Fs::new(1 << 20);
    let _ = fs.set_node_limit(200);
    let root = fs.create_dir(ROOT, b"c", 0o755).unwrap();
    let dev = fs.create_dir(root, b"dev", 0o755).unwrap();
    // What compartment_grant_device does.
    fs.create_device(dev, b"null", Device::Null).unwrap();
    let null = fs.lookup(root, root, b"/dev/null").unwrap();
    let q = quota(1 << 20, 4);
    let tmp = fs.create_dir_as(root, b"tmp", 0o755, Some(&q)).unwrap();
    assert_eq!(q.nodes.used(), 1);
    // What linkat does: Fs::link(source, dir, name).
    let mut made = 0;
    loop {
        let name = alloc::format!("l{made}");
        match fs.link(null, tmp, name.as_bytes()) {
            Ok(()) => made += 1,
            Err(_) => break,
        }
    }
    // Another tree, with its own untouched quota, can no longer create.
    let other = quota(1 << 20, 100);
    let r = fs.create_file_as(ROOT, b"victim", 0o644, Some(&other));
    assert!(made > 4);
    assert_eq!(q.nodes.used(), 1);
    assert_eq!(r, Err(Errno::ENOSPC));
}

#[test]
fn probe_growing_an_unowned_file_then_unlinking_its_links_refunds_nodes_never_charged() {
    let mut fs = Fs::new(1 << 20);
    let root = fs.create_dir(ROOT, b"c", 0o755).unwrap();
    // A file the launcher (no quota) or the boot image put in the tree.
    let f = fs.create_file(root, b"given", 0o644).unwrap();
    let q = quota(1 << 20, 4);
    for i in 0..4 {
        fs.create_file_as(root, alloc::format!("own{i}").as_bytes(), 0o644, Some(&q)).unwrap();
    }
    assert_eq!(q.nodes.used(), 4);
    assert_eq!(fs.create_file_as(root, b"more", 0o644, Some(&q)), Err(Errno::ENOSPC));
    // Links to the unowned file: free.
    for i in 0..4 {
        fs.link(f, root, alloc::format!("l{i}").as_bytes()).unwrap();
    }
    assert_eq!(q.nodes.used(), 4);
    // Grow it by one byte: the quota now owns it.
    fs.write_as(f, 0, b"x", Some(&q)).unwrap();
    // Unlink the links: each gives the quota a node it never paid.
    for i in 0..4 {
        fs.unlink(root, alloc::format!("l{i}").as_bytes()).unwrap();
    }
    assert_eq!(q.nodes.used(), 0); // its 4 own files still exist
    let mut extra = 0;
    while fs.create_file_as(root, alloc::format!("x{extra}").as_bytes(), 0o644, Some(&q)).is_ok() {
        extra += 1;
    }
    assert_eq!(extra, 4);
}

#[test]
fn probe_a_pty_node_can_be_renamed_and_outlives_its_name() {
    let mut fs = Fs::new(1 << 20);
    let root = fs.create_dir(ROOT, b"c", 0o755).unwrap();
    let dev = fs.create_dir(root, b"dev", 0o755).unwrap();
    let pts = fs.create_dir(dev, b"pts", 0o755).unwrap();
    // What new_pty does.
    fs.create_device_mode(pts, b"3", Device::Pts(3), 0o600).unwrap();
    // The compartment: rename("/dev/pts/3", "/keep").
    fs.rename(pts, b"3", root, b"keep", 0).unwrap();
    // What Drop for TtyOpen (master) does; its error is ignored there.
    assert_eq!(fs.unlink(pts, b"3"), Err(Errno::ENOENT));
    let kept = fs.lookup(root, root, b"/keep").unwrap();
    assert_eq!(fs.kind(kept).unwrap(), Kind::Device(Device::Pts(3)));
    // And a hard link works too.
    fs.create_device_mode(pts, b"4", Device::Pts(4), 0o600).unwrap();
    let four = fs.lookup(root, root, b"/dev/pts/4").unwrap();
    fs.link(four, root, b"keep4").unwrap();
    fs.unlink(pts, b"4").unwrap();
    let kept4 = fs.lookup(root, root, b"/keep4").unwrap();
    assert_eq!(fs.kind(kept4).unwrap(), Kind::Device(Device::Pts(4)));
}

#[test]
fn probe_image_symlinks_stay_in_the_root() {
    let mut fs = Fs::new(1 << 20);
    fs.create_file(ROOT, b"secret", 0o600).unwrap();
    let etc = fs.create_dir(ROOT, b"etc", 0o755).unwrap();
    fs.create_file(etc, b"passwd", 0o600).unwrap();
    let apps = fs.create_dir(ROOT, b"apps", 0o755).unwrap();
    let img = fs.create_dir(apps, b"img", 0o755).unwrap();
    let entries = [
        entry(b"bin", cpio::Kind::Directory, b""),
        entry(b"bin/a", cpio::Kind::Symlink, b"/secret"),
        entry(b"bin/b", cpio::Kind::Symlink, b"../../secret"),
        entry(b"bin/c", cpio::Kind::Symlink, b"../../../../../../etc/passwd"),
        entry(b"bin/d", cpio::Kind::Symlink, b"/../../etc"),
        entry(b"up", cpio::Kind::Symlink, b".."),
        entry(b"loop", cpio::Kind::Symlink, b"loop"),
        entry(b"abs", cpio::Kind::Symlink, b"/apps/img/../../secret"),
    ];
    fs.unpack(img, &entries).unwrap();
    // A name through a link in the archive is refused, not followed.
    let through = [entry(b"up/planted", cpio::Kind::File, b"x")];
    assert!(fs.unpack(img, &through).is_err()); // ENOTDIR
    assert!(fs.lookup(ROOT, ROOT, b"/planted").is_err());
    assert!(fs.lookup(ROOT, apps, b"planted").is_err());
    // Layer it over a private tree and resolve from there.
    let var = fs.create_dir(ROOT, b"var", 0o755).unwrap();
    let private = fs.create_dir(var, b"p", 0o755).unwrap();
    fs.freeze(img).unwrap();
    fs.layer(private, img, None).unwrap();
    for root in [img, private] {
        for path in [
            &b"/bin/a"[..], b"/bin/b", b"/bin/c", b"/bin/d", b"/up", b"/abs", b"bin/c",
            b"up/up/up/secret", b"/bin/d/passwd", b"/up/../../etc/passwd",
        ] {
            for follow in [true, false] {
                if let Ok(ino) = fs.resolve(root, root, path, follow) {
                    assert!(
                        fs.is_beneath(root, ino) || fs.kind(ino).unwrap() == Kind::Symlink,
                        "{:?} from {root} reached {ino}",
                        core::str::from_utf8(path)
                    );
                }
            }
            // O_CREAT through the link stays inside too.
            if let Ok((dir, _)) = fs.create_parent(root, root, path) {
                assert!(fs.is_beneath(root, dir));
            }
            if let Ok(ino) = fs.resolve_for_write(root, root, path, true, None) {
                // The outside files are the only ones with mode 0600.
                assert!(
                    fs.kind(ino).unwrap() != Kind::File
                        || fs.stat(ino).unwrap().mode & 0o777 != 0o600
                );
            }
        }
        assert_eq!(fs.resolve(root, root, b"/loop", true), Err(Errno::ELOOP));
    }
}
```

## Fixes (added after the review)

| # | Status | Record |
| --- | --- | --- |
| 1 | Fixed; reproduced first (the kept node read the other compartment's typed line) | F-0030, `compartment.pty_kept` |
| 2 | Fixed; reproduced first (256, then 339 cached pages charged to no one) | F-0031, `compartment.cache_charged` |
| 3 | Fixed; probes 1 and 2 kept as host tests, expecting the fix | F-0032, host tests, `compartment.tmpfs_quota` |
| 4 | Fixed; reproduced by undoing the fix | F-0033, `socket.rights` |
| 5 | Fixed; reproduced by undoing the fix | F-0034, `exec.launch` (launchprobe step 7b) |
| 6 | Fixed (locks, mode and times, the termios lock); TCSETS on a shared terminal stays allowed, as on Linux | F-0035, `compartment.handed_locks`, `tty.lock_settings_system_only`, escfs 61 to 63 |
| 7 | Fixed by construction; not reproduced (a race) | F-0036 |
