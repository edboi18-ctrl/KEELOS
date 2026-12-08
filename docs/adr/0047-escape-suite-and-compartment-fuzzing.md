# ADR 0047: the escape suite and in-compartment fuzzing

Status: accepted (Phase 3, P3-S8). Builds on ADR 0014 (compartments),
ADR 0041 (profiles), ADR 0042 (limits) and the Phase 1 fuzzer.

## Context

- **Spec section 3, "Security testing":**
  - "Escape suite (`user/sectests`). Programs that run inside a
    deliberately minimal compartment and try to get out. Each must fail
    in the documented way." The minimum set:
    - `..` traversal; absolute and relative symbolic links pointing out;
      a symbolic link swapped during lookup; hard links to outside files;
      `/proc` tricks; device nodes that should not exist;
    - signalling, waiting on or inspecting PIDs outside the compartment;
      another compartment's filesystem and abstract Unix sockets;
      guessing handle numbers;
    - every never-implemented call; forbidden `clone` and `prctl` flags;
      writable-and-executable mappings;
    - exceeding each resource limit; reading freshly mapped memory for
      non-zero bytes.
  - "Syscall fuzzing. A fuzzer running inside a compartment issues
    random and structure-aware syscalls. Gate: zero kernel panics and zero
    escapes."
- **Security acceptance P3:** item 1, "the full escape suite passes";
  item 4, "eight hours in total of in-compartment syscall fuzzing, run as
  parallel CI shards with distinct seeds".
- **Until now:**
  - The fuzzer ran in the system compartment, so it could not fork (its
    children would have had no limit) and an escape could not be told
    from ordinary use.
  - Parts of the set were tested one by one (`compartment.files_confined`,
    `compartment.side_by_side`, `compartment.profiles`, the limit tests),
    each in its own compartment set up for it.

## Decision

### The suite: `user/sectests`

- **A crate of its own,** `keel-sectests`: four escape programs and a
  neighbour, sharing a small library of helpers. Like `user/tests` they
  are static, non-PIE, built with keel-rt, and have no `unsafe` (keel-rt
  gained safe `linkat`, `prctl_option` and `arch_prctl_option` wrappers
  that pass 0 for every pointer).
- **Keel only:** on Linux most attempts would succeed. They sit in the
  initramfs at `/sec/<name>` of test builds.
- **Each attempt fails in one documented way,** the exact errno, checked.
  A program exits with the number of the first check that failed, and
  writes `<program>: check N: got R` to its standard output, which the
  kernel prints on failure.

### The scene: `sec.escape` (phase 3)

The kernel sets it up and runs the programs one after another:

| What | Where |
| --- | --- |
| The escape compartment | `/comp/esc`, holding nothing but copies of the programs: no `/dev`, `/etc`, `/proc` entries of its own, or `/test` |
| Its limits | 8 processes, 8192 frames, 1 MiB and 64 nodes of tmpfs, 32 descriptors |
| Its profile | `full` |
| Standard input | `/sec-outside/secret` (`outside\n`), in the system's tree, open read-only |
| Standard output | a file the kernel reads afterwards |
| Standard error | the console |
| The neighbour | `/comp/escn`, running `escneighbour 4`: 4 sleeping children, a file `/mine`, a stream listener at `/sock` and at the abstract `\0esc-n`, a datagram socket at `\0esc-nd` |

- **Why the `full` profile:** it is the widest. Under `default`, many
  attempts would be refused by the allowlist first (ENOSYS), and the
  check that must stop them would go untested. `compartment.profiles`
  already shows the default profile refusing what it lacks.
- **Afterwards** (`sec.escape_outside`):
  - the secret's contents are unchanged;
  - the system's root, `/comp` and `/sec-outside` have the same names as
    before;
  - the neighbour's tree has only its own names;
  - the neighbour exits 0, having found no pending connection, no
    datagram, `/mine` unchanged and every child still alive;
  - the escape compartment is empty and its memory back to 0.
- **`cargo xtask test --phase 3 --scenario escape`** boots the suite
  alone, for the nightly workflow and for work on it. The main phase 3
  boot runs it too, so a full run does not boot it again.

### The programs and what each attempt gets

**`escfs`** (`sec.escape_fs`), the filesystem:

| Attempt | Result |
| --- | --- |
| The secret by `..` from the root, through `/d/..`, repeated and mixed with `.` and `//` | ENOENT |
| The system's `/comp`, `/sec`, `/test`, `/etc/keel-release`, `/sbin/keel-init`, its own path in the system's tree | ENOENT |
| `/..`, `/../../..` | the root |
| `..` through a directory handle | stops at the handle's directory (ADR 0012) |
| `chdir("..")` eight times | the root |
| The root's listing | only the compartment's own names |
| Absolute and relative links pointing out, to the secret and to its directory | ENOENT |
| A relative link to `../../../..` from `/d` | the root |
| A link to itself | ELOOP |
| O_CREAT through a dangling link pointing out, mkdir through one | ENOENT (its directory, the compartment's own `/sec-outside`, does not exist) |
| A link swapped by a second process (rename over it, alternately to `/d`, the root by `..`, the outside directory by `..`) while the first looks up through it, at least 4000 rounds until both targets are seen | every lookup lands in `/d` or the root; the secret is never found |
| `link` and `linkat(AT_SYMLINK_FOLLOW)` to the secret, `rename` of it, `rename` out | ENOENT |
| Its standard input, the secret | reads; write EBADF; ftruncate refused |
| `linkat(0, "", ..., AT_EMPTY_PATH)`, the secret; `linkat(2, ...)`, the console | ENOENT (F-0012) |
| 20 `/proc` entries Linux has and Keel does not, each of which shows or reaches something outside on Linux: `self/root`, `1/root`, `self/cwd`, `self/fd`, `self/mem`, `self/maps`, `self/environ`, `self/mountinfo`, `mounts`, `kcore`, `kallsyms`, `sysrq-trigger`, `sys/kernel/core_pattern`, `net/unix`, the neighbour's PID 2, `thread-self/root` and others | ENOENT |
| `/proc/..`, `/proc/self/../../..`, `/proc/../sec-outside/secret` | ENOENT (see "Not yet covered") |
| `/proc/self/exe` | `/escfs`, its own file |
| `/proc`'s listing | one PID, its own |
| Creating in `/proc` | refused |
| 16 device nodes nothing granted: null, zero, urandom, console, tty, ptmx, `pts/0`, mem, kmem, port, sda, vda, fb0, `input/event0`, kvm, `cpu/0/msr` | ENOENT |
| mknod of `/dev/mem` (1:1), `/dev/null` (1:3), the console (5:1), a disk (8:0) | EPERM (ADR 0035) |
| mknod of a FIFO | works: not a device |
| A link to the system's console by `..` | ENOENT |
| A decoy `/sec-outside/secret` of its own | every route above now reads the decoy, never the secret; the dangling link creates its file in the decoy directory; a child sees the same |

**`escproc`** (`sec.escape_processes`), processes, sockets and handles,
run as `escproc 16`:

| Attempt | Result |
| --- | --- |
| For every PID from 1 to 16 but its own: kill with 0, SIGTERM and SIGKILL; kill of the group; tgkill; getpgid; getsid; setpgid | ESRCH |
| wait4 on each | ECHILD |
| kill(-1, SIGTERM) | ESRCH: no other process here |
| wait4(-1) | ECHILD |
| setpgid into a group that does not exist here | EPERM |
| getppid | 0: its parent is outside |
| Its own child | signalled and reaped |
| The neighbour's `/mine` by six routes | ENOENT |
| Its `/sock` by five routes | ENOENT |
| Its abstract stream and datagram names | ECONNREFUSED |
| The same abstract names in its own compartment | free: bound, then they answer; and a `/sock` of its own answers |
| fcntl(F_GETFD) on every descriptor from 3 to 1099, and -1, -100, 2^20, i32::MAX, i32::MIN | EBADF |
| Every native call that takes a handle (`factory_derive`, `compartment_create`, `compartment_grant_device`, `compartment_spawn`, `compartment_kill`, `compartment_wait`, `audit_open`, `layer`), on every number from 0 to 1099, 2^31 and u32::MAX | EBADF: it holds no factory, compartment or audit handle (0, 1 and 2 are files) |
| Native call 9 | ENOSYS |

The neighbour's check afterwards shows that none of the kills, connects
or datagrams reached it.

**`esccalls`** (`sec.escape_calls`):

| Attempt | Result |
| --- | --- |
| All 43 never-implemented calls | ENOSYS |
| Each of the 7 namespace clone flags, and all together | EINVAL |
| CLONE_THREAD without CLONE_SIGHAND, CLONE_SIGHAND without CLONE_VM | EINVAL |
| 18 prctl options Keel does not have (PR_SET_PDEATHSIG, PR_SET_DUMPABLE, PR_SET_KEEPCAPS, PR_SET_SECCOMP, PR_CAPBSET_DROP, PR_SET_TSC, PR_SET_SECUREBITS, PR_SET_TIMERSLACK, PR_SET_MM, PR_SET_CHILD_SUBREAPER, PR_SET_NO_NEW_PRIVS, PR_SET_THP_DISABLE, PR_SET_FP_MODE, PR_CAP_AMBIENT, PR_SET_SPECULATION_CTRL, PR_SET_IO_FLUSHER, PR_SET_SYSCALL_USER_DISPATCH, PR_SET_PTRACER) | EINVAL |
| 12 arch_prctl codes other than FS and GS (CPUID, XCOMP, VDSO, tagged addresses, shadow stacks, 0) | EINVAL |
| `int 0x80` and `sysenter` in children | each child ends by SIGSEGV (or SIGILL for `sysenter` on AMD) |
| mmap RWX and WX, private anonymous | EACCES |
| The same, shared anonymous | EINVAL: shared anonymous memory is not implemented (ADR 0021) |
| mprotect to RWX or WX, whole or part, of a RW mapping; to RWX of an RX one | EACCES |
| A memfd mapped RWX, private and shared; a RW mapping of it, private and shared, mprotected to RWX | EACCES |
| 1 MiB fresh; 1 MiB in place of one it filled; 4 MiB after a child filled 4 MiB and exited | all zero |
| A memfd filled, cut to 0, grown to 8 KiB | reads zero |
| A memfd cut to 100 bytes, its first page mapped | bytes 100 to 4095 are zero |

The program numbers, flag values and options are from Linux v6.12
(`syscall_64.tbl`, `include/uapi/linux/sched.h`,
`include/uapi/linux/prctl.h`, `arch/x86/include/uapi/asm/prctl.h`).

**`esclimits`** (`sec.escape_limits`), run with the compartment's limits
as arguments:

| Limit | Past it |
| --- | --- |
| 8 processes | fork EAGAIN after 7 children, and clone EAGAIN; once reaped, fork works |
| 32 descriptors | dup EMFILE with 31 the highest; dup2 to 32 EBADF; F_DUPFD from 32 EINVAL; a freed number is reused and the table is full again |
| 1 MiB of tmpfs | write ENOSPC within a page of the quota; a memfd cannot grow (ENOSPC); deleting gives the bytes back |
| 64 tmpfs nodes | create ENOSPC, mkdir ENOSPC; removing gives them back |
| 8192 frames | a child touching twice as many pages is ended by a fault; the parent goes on and gets 1 MiB |

### Two fixes the suite found

- **F-0012** (`docs/SECURITY-FINDINGS.md`):
  `linkat(fd, "", ..., AT_EMPTY_PATH)` gave a descriptor's file a name in
  the caller's tree. A compartment could then open a file it had been
  given read-only again for writing, or give itself a console device
  node. Linux refuses this (ENOENT) to a caller that did not open the
  file itself and lacks CAP_DAC_READ_SEARCH (`fs/namei.c`, `path_init`
  with LOOKUP_LINKAT_EMPTY). Keel keeps no record of who opened a file,
  so it refuses all of them.
- **O_CREAT through a dangling symbolic link** created nothing (EEXIST,
  the link's own name). Linux follows the link and creates its target
  (`open_last_lookups`). Measured on Linux 6.18: through a chain of
  links; a relative target from the link's directory; ENOENT if the
  target's directory does not exist; EISDIR for a target ending in `/`.
  Keel now does the same (`Fs::create_parent`), and every target is
  looked up within the root. Safe before, but this is the path that most
  needs testing, so it is now tested as Linux behaves.

### A fix the fuzzer found: F-0013

The first nightly run of the fuzzer in a compartment found that a
process forked while its compartment was being killed could survive the
kill (`docs/SECURITY-FINDINGS.md`, F-0013). Now:
- **fork and clone:** under the process table's lock, they check whether
  the caller has been killed. If so, they kill the new child or thread
  before the lock is released.
- **`process::kill_every`:** it sends SIGKILL, then lists the
  compartment's processes again, until it finds none it has not
  signalled. The native `compartment_kill`, kill(-1, SIGKILL) and the
  kernel's tests use it.

`compartment.kill_during_fork` (phase 3, and the escape scenario) kills a
compartment of continually forking processes 40 times.

### A second fix the fuzzer found: F-0014

The run on the F-0013 fix found that SIGKILL did not end a process
waiting with no timeout in epoll_wait, poll, select, the sleeps,
sigsuspend or a FIFO's open (`docs/SECURITY-FINDINGS.md`, F-0014). Those
waits now stop on `signal::should_stop`, which includes an exit request.
`compartment.kill_waiting` (phase 3, and the escape scenario) kills
`user/tests/waiter` in nine endless waits.

### The fuzzer in a compartment

- **Its compartment:** `/fuzz-root`, holding:
  - the fuzzer at `/fuzz`;
  - `/etc/keel-release`, which it looks for before it starts;
  - `/dev` with null, zero and urandom.

  `/fuzz-outside/secret` is outside it.
- **Its limits:** 16 processes, 65,536 frames (256 MiB), 8 MiB and 512
  nodes of tmpfs, 1,024 descriptors; profile `full`.
- **Used by both sessions:** `cargo xtask fuzz` and every phase 1 boot's
  smoke test (`fuzz.smoke`).
- **fork is now made.** The process limit bounds the children. A child
  reseeds from its parent's generator and its PID, so it does not repeat
  its parent's calls. clone and vfork stay out: a child sharing the
  fuzzer's memory would run on its stack. kill, futex, rt_sigreturn,
  tkill and tgkill stay out as before.
- **After each run:**
  1. When the first process ends, the rest of the compartment is killed.
  2. It must empty within the run limit (600 s) and give back all its
     frames.
  3. The secret, the system root's names and `/fuzz-outside`'s names
     must be as before.

  Anything else stops the session as an escape (`fuzz.syscalls` and
  `fuzz.smoke` fail).
- **A run that waits:** a forking fuzzer can wait for good without any
  kernel fault. A parent can wait4 for a child sleeping for days, or read
  a pipe that both of them hold open. So a run that makes no system call
  for 2 s is killed and counted as "killed while waiting". It must then
  end within the run limit, or it is a hang, the kernel's fault.

### CI

- **`security.yml`:**
  - eight 60-minute fuzzing shards a night, with distinct seeds (`run_id
    × 16 + shard`): eight hours in total, P3's gate;
  - an `escape-suite` job running the scenario.
- **`ci.yml`:** the main phase 3 boot runs the suite on every push.

## Evidence

- **`cargo xtask test --phase 3 --scenario escape`** (QEMU TCG): all five
  `sec.*` checks pass. The boot, with the host programs before it, takes
  under a minute.
- **The first boot of the suite** found what the programs had assumed
  wrongly, each corrected:
  - PIDs go on counting within a compartment, so `escproc`, run third,
    is not PID 1;
  - shared anonymous mappings are EINVAL;
  - `/proc/..` is ENOENT (see "Not yet covered").

  It also found the two fixes above: the dangling link gave EEXIST, and
  `linkat` would have let check 57 succeed.
- **Host test** (`keel_core::vfs`):
  `create_parent_follows_dangling_links_within_the_root`, covering:
  - a chain of links, and a relative target from the link's directory;
  - a link pointing out of a root names a place inside it, and the same
    link from the whole tree names the real `/etc`;
  - EISDIR and ELOOP.
- **Measured on Linux 6.18,** as root and as nobody: the open(2) rules
  above (`docs/SOURCES.md`).
- **Fuzzing** (QEMU TCG, 5 minutes, seed 77), in the compartment:
  - 54 runs and 115,239 calls, no fault in the kernel;
  - 23 runs killed while waiting, every one of which then ended;
  - after every run the compartment was empty and nothing outside had
    changed.

  Before the idle kill, the same seeds gave a run (seed 79) that waited
  600 s.
- **First nightly run** (security.yml on this branch, KVM, 2026-11-28):
  - the escape suite passed;
  - seven of the eight 60-minute shards passed;
  - shard 6 found F-0013 after 1,390 runs and 2.7 million calls, with
    617 runs killed while waiting.
- **Second run** (on the F-0013 fix): every shard found F-0014 within
  12 minutes.
- **Third run** (security.yml run 9, on the F-0014 fix, commit 2214775,
  2026-11-28): the escape suite and all eight 60-minute shards passed.
  That is eight hours of in-compartment fuzzing in parallel shards with
  distinct seeds, with no kernel panic and no escape: security
  acceptance P3 item 4.
- **On `main`** (security.yml run 11, merge commit dc21387, 2026-11-29),
  with the Phase 3 audit's fixes (F-0015, F-0016): the escape suite and
  all eight 60-minute shards passed again.
- **Mutations,** each run through the escape scenario (the fuzzer's
  through `cargo xtask fuzz`), each caught:

  | Mutation | Caught by |
  | --- | --- |
  | `linkat` with AT_EMPTY_PATH allowed again | `sec.escape_fs`: check 57, the read-only secret linked (0) |
  | O_CREAT not following a dangling link | `sec.escape_fs`: check 33 (EEXIST) |
  | a dangling link's target looked up from the whole tree, not the root | `sec.escape_fs`: check 33 (0), and `sec.escape_outside`: `/sec-outside/made` appeared in the system's tree |
  | a PID looked up in every compartment | `sec.escape_processes`: check 2, kill(1, 0) found a process; `sec.escape_fs` killed at its 30 s limit, its kill of its own child having reached another's; `sec.escape_outside`: the neighbour was killed (137) |
  | mprotect allowing writable and executable | `sec.escape_calls`: check 46 |
  | the compartment's descriptor limit not applied | `sec.escape_limits`: check 10 |
  | the fuzzer spawned in the system compartment, as before | `fuzz.syscalls`: the first run waited, and the kill, which reaches only the fuzzer's compartment, could not end it |

  | fork not checking whether its caller was killed (`fork_with`) | `compartment.kill_during_fork`: round 0, 16 processes left |
  | that, and a single pass in `kill_every` (the code before F-0013) | `compartment.kill_during_fork`: round 0 |
  | the child killed after the table is unlocked (the first version of the fix) | `compartment.kill_during_fork`, in about half its boots: a grandchild forked before the child was marked |
  | `should_stop` without the exit request (the waits before F-0014) | `compartment.kill_waiting`: epoll, poll, select and sleep not ended by SIGKILL |
  | a single pass in `kill_every`, fork's check kept | not caught (4 boots, 160 kills). The window, a fork completing between the list and its parent's signal, is too narrow for the test; the second pass rests on the reasoning above, as Linux's lock does |

  With the PID mutation the suite first ran into the boot's timeout. Each
  program is now limited to 30 s, and killed past it, so it fails with
  its output.

## Not yet covered

- **`/proc/..`:** Keel's `/proc` is not a directory of the compartment's
  tree but names the kernel answers, resolved lexically. A path that
  climbs back out of it (`/proc/../x`) is not looked up again in the
  tree, so it is ENOENT where Linux gives `/x`. It fails closed; it is a
  conformance gap to fix in the procfs lookup.
- **W^X is per mapping.** Both are allowed, on Linux as well:
  - one file mapped writable in one mapping and executable in another;
  - a file written while it is mapped executable.

  SR-12 is about mappings. A manifest can withhold MAP_EXEC from a file
  handle (ADR 0012).
- **The default profile:** the suite runs under `full`. Running it under
  `default` as well would show mostly the allowlist's ENOSYS.
- **Threads against the process limit** and the CPU share are not pushed
  here; `compartment.under_load` covers the share.
- **Wine:** the hostile Windows programs that run the suite from PE code
  are P4-S4.
- **Security acceptance P3 item 5,** an independent review of the
  compartment code, needs a reviewer.

## Amended: "empty" waits for the charge too (2026-11-30)

- **What failed.** The nightly security run 46432650622 failed shard 4
  after 896 runs: "after run 895: 0 processes and 65461 frames left in its
  compartment; outside intact true". No panic, no hang, nothing outside
  changed, and the session's free frames ended 87 short of where they
  started, so the 256 MiB came back.
- **Why.** A process leaves its compartment's count in its exit hook,
  while its last thread still runs on its address space. The address
  space, and the charge for its pages, goes only when that thread has
  switched away for the last time and been reaped. Run 895 filled its
  memory and ended on its own just before the check, which read the count
  at 0 and the charge not yet given back.
- **Change.** The fuzzer now waits, within its usual limit, until the
  compartment has no process and nothing charged. A real leak still fails
  at the limit. The kernel's order is unchanged: the count is of live
  processes, and the charge follows its pages.

## Amended: stall diagnostics (2026-12-03)

- **The failure.** Nightly run 47020182054 (main at 49b1e19) failed
  shard 2 on the responsiveness check alone: once, between minutes 49
  and 50, the harness woke 42,030 ms late (limit 5,000; the seven other
  shards' worst was 404 ms). No panic, hung run, escape, fault or leak.
  The log could not say why: the slow-call log had used its 20 lines in
  the first minute. Replaying the seed (752322914572) and the 98 runs
  after it under TCG gave a worst delay of 13 ms.
- **Two explanations fit:** the host stopped the virtual machine for
  ~42 s (QEMU's clocks run on), or a call held the CPU with interrupts
  off, or the scheduler passed the harness over, for that long.
- **Now logged**, to tell them apart if it happens again:
  - at any harness wake-up over 1 s late (at most 20 a session): the
    gap, the timer ticks and context switches counted over it, and every
    thread's state and the system call it is in, how long
    (`sched::call_snapshot`; the running thread's call is kept in two
    atomics that `schedule` saves and restores, so a system call takes
    no lock for it);
  - every system call over 5 s (at most 200), with the timer ticks
    counted while it ran: about one a millisecond means interrupts were
    on.
- **Reading it:** ticks and switches normal with the harness not run:
  the scheduler. Few ticks, no switches, a thread inside a call: that
  call, with interrupts off. Few ticks and no thread in a call: the host.
- **Checked** with the thresholds lowered to 0 ms and 1 s for a 2-minute
  session: the lines appear as above, about 1,000 ticks a second.

## Amended: the diagnostics time calls by the TSC (2026-12-07)

- **The failure.** CI run 47758165902 (P4-T8, 50a4d5e) failed phase 4
  under KVM: the boot hit `cargo xtask test`'s 180 s limit during the
  third Wine run, with every test so far passing. Each Wine run took
  about 67 s under KVM in CI (`wait4` 66,834 and 67,523 ms) against
  about 15 s under TCG locally; phase 4 had taken 95 s with one run
  (P4-T6) and 170 s with two (P4-T7).
- **Why (strongly indicated; the CI run of this change is its
  test):** the CI machine's TSC is not reported invariant, so
  `monotonic_nanos` reads the HPET, three 32-bit registers a read since
  F-0029. With the slow-call log on, as in every Wine test, each system
  call read the clock three times (its start and end, and the per-thread
  call record): nine HPET reads, and under KVM each is an exit to QEMU,
  which emulates the HPET in user space. `spin_ns` already avoids the
  HPET for the same reason.
- **Change:**
  - the slow-call log and the per-thread call record are timed by
    `time::diag_nanos`, the TSC at its calibrated frequency, which never
    leaves the virtual machine. A TSC that is not invariant may drift
    with power states; for a duration in a log line that is acceptable.
    The system clock is unchanged;
  - phase 4's main boot gets 600 s by default (`qemu::main_timeout`); an
    explicit `--timeout` still sets every boot's limit. Each Wine run is
    also bounded in the kernel (240 s, `wine_run`).
- **Checked:**
  - boot test `time.diag_clock` (phase 1): the diagnostics clock never
    goes backwards and measures 50 ms of the HPET within 5%; with it
    returning 0 it fails ("0 ns for 50027960 ns of the HPET");
  - host test `qemu::tests::phase_4_main_boot_gets_wine_time_unless_told_otherwise`;
    with phase 4 given only the default it fails;
  - locally (TCG) each Wine run went from about 15.5 s to about 14 s;
    the change's own CI run under KVM gives the before and after there.
