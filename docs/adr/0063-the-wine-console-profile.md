# ADR 0063: the `wine-console` profile, from what Wine was observed to do on Keel

Status: accepted (Phase 4, P4-S3; SR-7).

## Context

SR-7: "Each compartment has a syscall allowlist and, per device type, an
ioctl allowlist. The default profile is the set Wine was observed to
need." P4-S3: "Reduce the `wine-console` allowlist to the syscalls and
operations actually observed, each with its threat note." Security
acceptance P4: "the allowlist contains no syscall without a recorded
observation in the trace."

Until now Wine ran under `default` (ADR 0041), built from the Phase 3
trace of `wine cmd /c echo hello` on Linux. That trace is Linux's Wine,
not Keel's: on Keel some of its calls never come (netlink `sendto` and
`recvfrom`, `readv`, `select`), and Keel's own answers send Wine down
other paths (Keel has no `prlimit64`, so musl falls back to
`getrlimit`, which the trace never showed).

## Decision

- **Observe on Keel.** A `debug-tracing` kernel (test builds only,
  SR-21) records, for processes whose program is under `/opt/wine/`,
  every system call that reaches the profile check, the operation
  argument of `clone`, `fcntl`, `prctl` and `madvise` as the profile
  reads it, and every ioctl request with its object's class, allowed or
  refused (`kernel/linux-abi/src/observe.rs`). Phase 4 records across
  all its Wine runs: wineserver alone, `cmd /c echo hello`,
  `hello-crt.exe`, `hello.exe` and `seh.exe`.
- **The profile is the observation, less the never-implemented calls.**
  `wine-console` (id 2, `keel_core::profile::WINE_CONSOLE`): 84 calls
  plus the mechanism calls; `clone` 0x7d0f00 and 0x4111; `fcntl`
  F_SETFD, F_GETFL, F_SETFL, F_SETLK; `prctl` PR_SET_NAME and
  PR_SET_PTRACER; no `madvise`; TIOCGWINSZ on a terminal, a file and an
  "other" object, FS_IOC_GETFLAGS and VFAT_IOCTL_READDIR_BOTH on
  directories. `userfaultfd` was observed and stays out (never
  implemented, spec section 7).
  - What `default` refused but Wine made (`getrlimit`, TIOCGWINSZ on a
    file and another object) is in: it was observed, and Keel answers
    it exactly as the refusal did (ENOSYS, ENOTTY), so Wine sees no
    change and the audit log keeps its rate budget for refusals that
    mean something (ADR 0045).
  - Observed calls Keel has no handler for (11, from `sched_yield` to
    `membarrier`) are in and answer ENOSYS. Each note says what a
    handler would have to keep to.
- **The record.** `docs/wine-console.md` holds the observed lines and,
  per call, operation and request, whether Keel implements it and its
  threat note: what authority it gives a process in a Wine compartment
  and which right is checked (`syscalls.md` has each call's full rules).
- **Wine's manifests name it.** `xtask/src/wine.rs`'s `manifest` writes
  `profile = "wine-console"`; the manifest parser takes the name
  (`keel_manifest::Profile::WineConsole`, id 2), and keel-launch passes
  the number as before (ADR 0040). The launchprobe checks that run in a
  Wine compartment (`wine.env`, `wine.sealed`) run under it too.
- **`default` is unchanged.** It stays the Linux trace for manifests
  that name no profile. ADR 0041 expected P4-S3 to reduce `default`
  itself; a separate, named profile keeps the reduction tied to the
  workload it was observed for, as the spec's manifest example
  (`profile = "wine-gui"`) expects one profile per kind of Wine program.

## Checks

- **Host, `wine_console_is_the_observation`:** the profile's calls are
  exactly the record's rows plus the mechanism calls, in the record's
  order, each with a note; every operation and ioctl pair has its row;
  the "On Keel" column says "not implemented" exactly for
  `WINE_CONSOLE_ENOSYS`.
- **Host, `wine_console_operations`:** the four `default` calls not
  observed are refused, and so are other operations and requests.
- **Host, xtask:** Wine's manifest parses to `wine-console`, and the
  kernel's profile with that number is named `wine-console`.
- **Boot, `exec.launch` (phase 3):** launchprobe's unknown profile is
  now 3, the first number past `wine-console`'s (it was 2), and a
  factory under a `default` ceiling cannot derive one with
  `wine-console` (EPERM: it has `getrlimit` and ioctl requests the
  default lacks). keel-rt's `PROFILE_*` numbers are checked against the
  kernel's by a host test.
- **Boot, `wine.observed`:** Wine's runs, now under `wine-console`,
  asked for nothing outside it, and nothing was refused but
  never-implemented calls. It prints the observed lines, so a new
  observation can be compared with the record.
- **Boot, `wine.console_record`:** the record's not-implemented calls
  are exactly the observed calls the kernel has no handler for
  (`syscall::implemented`), so a new handler fails until its note is
  revisited.

## Consequences

- A Wine program that needs a call or operation no phase 4 program
  made is refused (ENOSYS or EINVAL) and logged. Adding it means a new
  observation and a row with its note, never widening wholesale (spec
  section 16, risks).
- The observation covers console programs only. Phase 4's remaining
  acceptance test (a child Windows process read through a pipe) and
  Phase 5's graphical programs will add their own rows, or a
  `wine-gui` profile.
- A call Wine makes only sometimes (a yield, a contended futex path)
  could be missing from one run. The boot check fails loudly on it
  rather than hiding it, and the call is added with its note.
