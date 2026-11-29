# Phase 3 security audit

Audit date: 2026-11-28. Commit audited: `79a1b75` (the working branch
`ccr-98559d88-wg9w0h`, 41 commits ahead of `main` at `cd16404`).

**Where the Phase 3 work lives.** The Phase 3 tasks that `main` carries
(`cd16404`) stop at P3-T5 first part. The finished phase — P3-T6 to
P3-T13, the socket/pipe/epoll/tty layers, the launch service, the escape
suite and the security items — is on `ccr-98559d88-wg9w0h` and has not
been merged to `main`. This audit is of that branch tip. Read it against
that branch, and merge it before relying on this verdict.

**Verdict: not clear to start Phase 4.** One finding blocks (E1): a
compartment can pin kernel memory far beyond its stated memory limit
through socket and pipe buffers, which are not charged to the
compartment. That is the cross-compartment denial of service that P3-S4,
ADR 0014, ADR 0042 and security-acceptance P3 item 3 promise to prevent,
and `docs/SECURITY-FINDINGS.md` treats unprivileged kernel-memory
exhaustion as phase-blocking (F-0011). The rest of what was checked held
up.

## What was run (QEMU 8.2.2, TCG, no KVM, Ubuntu 24.04)

- `cargo test --locked --offline`: passed.
- `cargo xtask audit --offline`: passed (advisory check skipped). The
  `unsafe` census is within ADRs 0006/0013; no new allowance.
- `cargo xtask test`: all host conformance programs passed, phase 0,
  phase 1 (every scenario), phase 2, and phase 3 main (`SUMMARY
  passed=59 failed=0`) including the escape-suite and
  kill-during-fork/kill-waiting checks and the BusyBox acceptance; the
  `busybox_testsuite` scenario was still finishing when this was written
  and had not failed.
- Proof of concept for E1: see that finding.

Not run: the eight-hour in-compartment fuzz gate (ADR 0047), the stress
test, anything under KVM or on real hardware, `cargo xtask dist`, and the
`wine-image` build/trace workflow (it needs Docker and ~18 min; I read
its recipe only).

## What was read

Privileged layer in full: `hal/arch/x86_64/entry.rs` and `idt.rs`
dispatch, `hal/syscall.rs` (the new fault/return hooks),
`hal/arch/x86_64/fpu.rs` (the signal-frame save/restore validation),
`hal/memory.rs` (the new frame copy helpers), `hal/sched.rs` (exit
requests, pending frames, fair queue, FPU save/load), `hal/vm.rs` (file
mappings, shared pages, the compartment `Account`), `core/frame.rs`.
Personality: `linux-abi/signal.rs` and `core/signal.rs` (delivery and
`rt_sigreturn`), `linux-abi/futex.rs`, `linux-abi/native.rs` (the launch
interface), `core/vm.rs` `Backing`, `core/compartment.rs` limits,
`core/pipe.rs`, and the size caps across the socket/epoll/tty/procfs
modules. ADRs 0014, 0019, 0040, 0042, 0043, 0047.

Not read (no audit; a clean result above says nothing about them):
`core/unix.rs` and `linux-abi/socket.rs` bodies beyond buffer sizing and
the E1 path, `core/epoll.rs`/`linux-abi/epoll.rs`, `core/tty.rs` and
`linux-abi/tty.rs` bodies, `core/procfs.rs`/`linux-abi/procfs.rs` bodies,
`linux-abi/fscalls.rs`, `linux-abi/jobs.rs`, `core/script.rs`,
`core/audit.rs`, `core/profile.rs`, `core/lock.rs`, `core/fairq.rs`
body, the `user/` programs (`keel-init`, `keel-shell`, `keel-launch`,
`sectests`, `manifest`), and still-unread Phase 1/2 files
(`core/acpi.rs`, `cpuvuln.rs`, `crypto.rs`, `keyboard.rs`, the APIC and
PS/2 drivers, `selftest.rs`).

## Finding E1 (blocks): kernel-object memory escapes the compartment limit

**Where.** The per-compartment memory budget
(`keel_core::compartment::Budget`) is charged in exactly one place,
`kernel/hal/src/vm.rs` (`Account::charge`): user pages and user page
tables. A grep for `charge` / `try_charge` across `kernel/` returns only
that file. Memory held by kernel objects on the kernel heap is charged to
no compartment:

- Unix-socket send/receive buffers (`kernel/linux-abi/src/socket.rs`):
  the queued datagrams and stream bytes are `Vec`/`VecDeque` on the
  kernel heap, bounded per socket by `SO_SNDBUF` (default
  `un::BUF_DEFAULT` = 212992 ≈ 208 KiB).
- Pipe buffers (`kernel/core/src/pipe.rs`): `PIPE_CAPACITY` = 64 KiB each.

The kernel heap's page source
(`kernel/hal/src/arch/x86_64/paging.rs`, `map_fresh_pages`) takes frames
through `memory::allocate_zeroed`, which — unlike `allocate_zeroed_user`
— does not consult the user reserve. So growing kernel objects drives
free memory down while charging no compartment and bypassing the reserve
guard.

**Proof of concept.** In a phase-3 self-test boot, with the `loadprobe`
program changed so that compartment A's children fill Unix-socket buffers
(via `socketpair` + non-blocking `write`) instead of only spinning:

```
mem: 1572864 frames managed, 1032385 free (4032 MiB)
poc: a child holds 206 MiB of socket data        (×15)
poc: 16 children made
TEST compartment.under_load FAIL ...
```

Compartment A was created with `memory_frames: 2048` — an 8 MiB memory
limit — yet each of its 15 children pinned 206 MiB of kernel memory
(about 25× A's entire budget per child), 3.1 GiB in total, and the
`compartment.under_load` responsiveness check (security-acceptance P3
item 3) failed in that run. The patch is appended. It was run in a
scratch worktree; nothing in the repository was changed.

**Why it is bounded but still a cross-compartment DoS.** Each buffer is
capped, but the number of sockets and pipes is bounded only by the
per-process handle limit (≤ 1024) and the process count — neither tied to
the memory budget. A compartment's reachable kernel memory is roughly
`processes × handles × buffer_size`, which for the limits a manifest may
set (`processes` up to 4096, `handles` up to 1024; `user/manifest`) is
hundreds of GiB, far more than the target's 8 GB (or 32 GB maximum). A
compartment that stays within its stated memory limit can therefore drive
free memory down to the kernel reserve (1/16 of RAM, clamped 16–256 MiB).
At that point the global admission check (`may_run_on_reserve`,
`kernel/linux-abi/src/syscall.rs`) returns `ENOMEM` for almost every
system call in **every** compartment, and user page faults are refused —
the exact failure P3-S4 and ADR 0042 claim to prevent, now reachable from
a compartment whose memory limit looks small. If a send-path heap
allocation cannot get a frame, the infallible `alloc` path aborts, which
is a kernel panic (F-0011's failure mode through an uncharged path).

I observed the 3.1 GiB directly on a 4 GiB guest that still had headroom;
I did not drive it to the reserve or to a panic, so the exhaustion
consequence is analysis from the accounting gap, not a reproduced panic.

**Change.** Charge socket and pipe buffer bytes — and any other kernel
allocation a program can grow (abstract-socket tables, epoll
registrations, queued ancillary descriptors) — to the owning
compartment's budget, as user pages are; or impose a per-compartment cap
on kernel memory. Whichever is chosen, `compartment.under_load` should
gain a variant that fills socket and pipe buffers rather than user pages,
and must keep the other compartment responsive. Until then ADR 0042's
"memory" limit does not bound a compartment's memory, and item 3 is not
met for this vector.

**Done when.** A compartment cannot pin kernel memory beyond its stated
limit, proven by a regression test of the shape above.

## Spot checks that held up

- **Signal return.** `rt_sigreturn` (`linux-abi/signal.rs::restore`)
  copies the context from the user stack, then hands the registers to
  `sched::set_pending_frame`; `prepare_user_return` still forces the user
  selectors, masks RFLAGS (only `FIX_EFLAGS` from the user context is
  kept, over `RFLAGS_FIXED`) and sanitises RIP/RSP on the way out, so a
  forged frame cannot change CS/SS/IOPL or return to a kernel address.
  The FPU area is validated before load: `fpu::valid_user_area` checks
  the size, `MXCSR` against `MXCSR_MASK`, and the XSAVE header, so
  `FXRSTOR`/`XRSTOR` cannot fault on attacker bytes.
- **execve / fork frames.** New programs start from a zeroed `TrapFrame`
  with `RFLAGS_FIXED`; a forked child enters through `enter_user_frame`,
  which runs the same `prepare_user_return`. 32-bit entry paths are
  closed: `IA32_SYSENTER_CS` is zeroed, there is no `int 0x80` gate and
  no 32-bit code segment.
- **File mappings and shared pages.** `Backing` records `may_exec` and
  `may_write`; `mprotect` cannot add `PROT_EXEC` without the handle's
  `MAP_EXEC`, nor `PROT_WRITE` to a shared mapping of a file not opened
  for writing. File and user-table frames in the fault path are charged
  through `Account` (this is the charged path; E1 is the *un*charged
  heap path).
- **Reference-count overflow** (Phase 2 audit item 4) has a lowerable
  limit and a host test; a frame shared by too many forks returns
  `TooManyReferences` rather than wrapping.
- **PID / procfs / signals are per compartment.** `/proc/<pid>` resolves
  only within the caller's compartment; `kill` and the job-control calls
  look up targets in the caller's compartment (ESRCH otherwise).
- **Supply chain.** No new vendored crate; the workspace additions are
  all first-party (`user/*`, `fuzz/*`). The new `wine-image.yml` and the
  expanded `security.yml` keep read-only tokens and SHA-pinned actions.

## Carried over (known, not new findings)

- **Futex timed waits poll every 1 ms** (ADR 0019, acknowledged). A
  timed `FUTEX_WAIT` sleeps 1 ms at a time; fair CPU shares bound the
  cost, but it is busy-ish and adds up to ~1 ms latency. Replace with a
  real timer wait when one exists.
- **Boot chain** still only detects corruption; signing and Secure Boot
  are the owner's steps (ADR 0010).
- **Hardware-only confirmations** (speculation mitigations, x2APIC,
  invariant TSC) remain for Phase 6.
- **Unread modules** above have had no audit; the socket, epoll, tty and
  procfs bodies are the largest and handle the most parser-like input.

## Proof-of-concept patch for E1

Applied to a scratch worktree at `79a1b75` and run with
`cargo xtask test --phase 3 --scenario main`. It rewrites `loadprobe`'s
fork-bomb child to fill socket buffers, widens the self-test's wait for A
to fill, and (unrelated) skips a host test whose check depends on the
absolute checkout path. Do not merge it; turn it into a regression test
that expects the buffers to be charged and the other compartment to stay
responsive.

```
(loadprobe bomb child, replacing the spin-only body)

fn hog() -> u64 {
    static CHUNK: [u8; 4096] = [0x5a; 4096];
    let mut bytes = 0u64;
    loop {
        let mut sv = [0i32; 2];
        if sys::socketpair(1, 1 | 0o4000, 0, &mut sv) < 0 {   // AF_UNIX, SOCK_STREAM|NONBLOCK
            return bytes;
        }
        for fd in sv {
            loop {
                let n = sys::write(fd, &CHUNK);
                if n <= 0 { break; }
                bytes += n as u64;
            }
        }
    }
}
// each of A's first 15 forked children runs hog() then spins;
// the result: 15 × 206 MiB = 3.1 GiB of kernel memory held by a
// compartment whose memory limit is 8 MiB.
```
