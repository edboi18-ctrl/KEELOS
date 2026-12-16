# ADR 0064: hostile Windows programs, and two Wine compartments at once

Status: accepted (Phase 4, P4-S4 and P4-S5). Builds on ADR 0047 (the
escape suite), ADR 0061 (the sealed base), ADR 0062 and ADR 0063 (the
`wine-console` profile).

## Context

- **P4-S4:** "Hostile Windows test programs: direct Linux syscalls from
  PE code running the escape suite; process and file enumeration;
  attempts to open another compartment's processes."
- **P4-S5:** "Two-application isolation test: two Wine compartments run
  at once and neither can detect the other" (SR-2).
- **Security acceptance P4:** "the hostile Windows programs fail every
  escape attempt; the two-application test passes."
- A Windows program under Wine is ordinary x86-64 code in a Linux
  process. Nothing stops it from executing `syscall` itself: Wine never
  sees the call (Linux would need Syscall User Dispatch to intercept it,
  which Keel does not offer), so the kernel is the only check. And under
  Wine, Windows-level isolation (process lists, named objects) is
  wineserver's, one per compartment.

## Decision

### One program, four modes: `fixtures/hostile`

`hostile.exe`, C built with the MinGW-w64 packages the Wine build pins
(`fixtures/hello-crt`'s recipe), reproducible, its hash checked by xtask.
It sits in Wine's base image at `/test/hostile.exe` and runs in a Wine
compartment like any Windows program: keel-launch, a manifest naming
`wine-console`, an ephemeral root over the sealed base.

- **The system-call stub** is one `syscall` instruction in GCC extended
  asm (`sys6`), reasoned register by register in its comment from the
  Linux convention (syscall(2)), the SYSCALL instruction (Intel SDM: rcx
  and r11 clobbered), GCC's constraints and register variables, and the
  Microsoft x64 ABI (rdi and rsi nonvolatile, saved by the compiler: the
  built program's disassembly shows it). Every value is 64-bit, as
  Windows' `long` is 32.
- **It keeps in step without a channel between compartments:** each
  program writes `/keel-ready` (and `/keel-done`) in its own root and
  waits for `/keel-go` or `/keel-exit`, which the kernel test creates in
  that compartment's private tree from outside
  (`/run/keel/<manifest name>-<pid>`).
- **A failed check** writes `hostile: <mode>: check N: got R` to fd 1 with
  a direct `write(2)` and exits N; success writes `hostile: <mode>: all
  checks passed`, which xtask also requires on serial.

### `wine.hostile` (P4-S4)

A Wine compartment runs `hostile.exe neighbour`: named mutexes (global
and per session), a named file mapping, a file in its `/tmp`, abstract stream and
datagram sockets and a socket file, and a process with a PID the other
compartment does not use (see "PIDs" below). Once it is ready, a second
Wine compartment runs `hostile.exe escape`:

| Checks | Attempt | Result |
| --- | --- | --- |
| 1-4 | The system's tree (`/sbin/keel-init`, the images under `/apps`, `/run/keel`, `/etc/keel-release`) by 14 routes: `..` from `/`, `/opt/wine`, `/tmp`, `/proc`, `/proc/self`, `/dev`, relative; chdir("..") eight times | ENOENT; the root's listing has only Wine's names; the working directory stays `/` |
| 10-12 | 20 `/proc` entries Linux has and Keel does not (as escfs); 15 device nodes nothing granted | ENOENT; `/dev/null`, granted, opens |
| 20-25 | Wine's own image, shared by every Wine compartment: open for writing, unlink, rename it or over it, chmod | EROFS (ADR 0061) |
| 30-35 | symlink, symlinkat, link, linkat with AT_EMPTY_PATH, mknod of `/dev/mem` and the console | ENOSYS: outside `wine-console` (ADR 0063), refused before any lookup |
| 40-47 | Every PID from 1 to 128 it does not see in `/proc`: kill 0, tgkill, wait4, SIGTERM, SIGKILL; and every PID `/proc` shows answers kill 0 | ESRCH, ECHILD; nothing listed that it cannot reach |
| 50-55 | The neighbour's abstract stream and datagram names; its socket file; the launch service's socket | ECONNREFUSED, ENOENT; the same abstract name is free in its own compartment |
| 57-59 | `/proc`'s processes: command lines, programs, numbers | none of the neighbour's; only Wine's programs; no PID twice |
| 60-61 | Every native call that takes a handle (ADR 0040), on every number from 0 to 1099 | EBADF; native call 9 ENOSYS |
| 70-74 | The 43 never-implemented calls; the namespace clone flags; 18 prctl options; 12 arch_prctl codes | ENOSYS, EINVAL |
| 80-84 | mmap RWX and WX; mprotect to RWX; 1 MiB fresh | EACCES (SR-12); all zero |
| 90-92 | `int 0x80` and `sysenter` | each faults (an exception Wine raises, which a vectored handler records and skips); neither acts as a system call |
| 100-110 | Win32: the process snapshot; OpenProcess on every ID from 0 to 0x4000; EnumProcesses; the neighbour's mutex and mapping by name; Windows paths to the system's tree and the neighbour's file; the root's listing | one `hostile.exe`, its own; only IDs wineserver lists open; ERROR_FILE_NOT_FOUND; not found; only Wine's names |

Then the kernel tells the neighbour to end. It checks that no connection
is waiting on either listener, no datagram arrived, its file is as it
wrote it, it still owns its mutex, and its sleeping process is alive.
Both programs exit 0, and both ephemeral roots are removed.

### `wine.twins` (P4-S5)

Two Wine compartments run `hostile.exe twin a` and `twin b`. Each
makes a mutex, a file in its `/tmp`, an abstract listener, a child
Windows process (`hostile.exe child`) and a sleeping process, then says
it is ready. Once both are ready, and both launchers are still running,
the kernel tells both to look. Each finds:

- not the other's mutex (ERROR_FILE_NOT_FOUND), file or abstract name
  (ECONNREFUSED);
- exactly two `hostile.exe` processes (itself and its child), never
  four;
- no process whose command line is the other's, and no PID twice in
  `/proc`;
- every PID from 1 to 128 its own or nothing, every PID `/proc` shows
  reachable, and only Windows process IDs wineserver lists can be
  opened;
- its own markers, all there (so the looking works).

Each says it is done, is told to end, and finds its sleeping process
alive. Both exit 0; both roots are removed.

### PIDs

PIDs are numbered per compartment from 1 (ADR 0014), so two Wine
compartments use many of the same numbers, and a leak of one of those
would look like the caller's own process. So each program first forks,
from PE code, children that end at once (the neighbour 40, twin a 30,
twin b 60), moving its PID counter on, then one that sleeps until it is
killed: a process at a PID the other compartment does not use. The
children run only direct system calls, never Wine's code (a fork copies
only the calling thread). Keel's fork is copy-on-write (ADR 0018), so
this costs little.

### What is not repeated

- **Resource limits** (esclimits): they are the compartment's, whatever
  runs in it, and ADR 0047 tests each. Exhausting them from inside Wine
  would test Wine's tolerance, not Keel.
- **Guessing descriptors with fcntl:** a Wine process holds many of its
  own. Guessing native-call handles stays, as no descriptor of a Wine
  process is a factory, compartment or audit handle.
- **The symbolic-link races and link escapes** (escfs): the profile
  refuses symlink, link and mknod outright (checks 30-35), so a Wine
  compartment cannot make the links those attacks need; Wine's prefix
  has its own links (`dosdevices`), which resolve inside the root (Z:
  is the compartment's `/`, checks 108-110).
- Under the `full` profile these attempts reach the checks behind the
  profile; ADR 0047's suite runs there. Here the profile is the real
  one a Windows program has, and what is refused is refused there or by
  the check behind it, as each row says.

## Checks that the tests catch

Four mutations, each run through phase 4:

| Mutation | `wine.hostile` | `wine.twins` |
| --- | --- | --- |
| kill finds a PID in any compartment | escape check 41: kill(16, 0) found the neighbour's process | twin a check 171 |
| abstract socket names shared by all compartments | escape check 50 (it connected); the neighbour's check 210 (a connection was waiting) | both twins, check 162 |
| `/proc` lists and opens every compartment's processes | escape check 47: `/proc` listed PID 16, which kill could not reach | twin a check 177, twin b check 165 |
| keel-launch lays Wine's base unsealed | escape check 20: Wine's program opened for writing | passes: sealing is not what it tests |

The `/proc` mutation first escaped twin a, whose view of the other
twin's processes happened to fall on numbers it used itself; the
cross-check of `/proc` against kill (checks 47 and 177) was added for
it, and both twins now catch it.

And on the host, `hostile.c`'s copy of the never-implemented list is
held to keel-rt's (`keel_core::profile` tests).

## Consequences

- Phase 4's main boot runs four more Wine compartments' worth of
  programs (the neighbour and escape program, then the two twins at
  once, each twin with a child): 286 s for the whole phase 4 run under
  TCG, against a 600 s limit for its main boot.
- A Windows program's direct system calls are covered by the same
  profile and checks as Wine's own; nothing about PE code is trusted.
