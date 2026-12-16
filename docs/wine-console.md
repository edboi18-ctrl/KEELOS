# The `wine-console` profile

The allowlist Wine's console programs run under on Keel (P4-S3,
ADR 0063; SR-7): the system calls, multiplexer operations and ioctl
requests Wine's processes were observed to make on Keel, and nothing
else. Every Wine manifest names it (`xtask/src/wine.rs`, `manifest`).
The profile is `keel_core::profile::WINE_CONSOLE`
(`kernel/core/src/profile.rs`); a host test holds it to this record, row
by row, and the phase 4 boot test `wine.observed` checks that Wine's runs
stay within it.

## How it was observed

A kernel built with `debug-tracing` (test builds only, SR-21) records
every system call that reaches the profile check from a process whose
program is under `/opt/wine/`, with the operation argument of `clone`,
`fcntl`, `prctl` and `madvise` as the profile reads it, and every ioctl
request with the kind of object it was made on, allowed or refused
(`kernel/linux-abi/src/observe.rs`). Phase 4 turns it on for its Wine
runs:

- `wineserver -f -p -d1` alone (`wine.server`);
- `wine cmd /c echo hello` (`wine.hello`);
- `wine hello-crt.exe`: printf, malloc, file I/O and a second thread
  (`wine.crt`);
- `wine hello.exe`, the Phase 2 program (`wine.console`);
- `wine seh.exe`: access violations, `__finally`, a division by zero and
  a C++ exception (`wine.seh`);
- `wine pipes.exe`: a child Windows process read through a pipe
  (`wine.pipes`, added 2026-12-12, ADR 0065; the observation with it was
  the same 85 calls, operations and requests as below).

The record below is from that run under the `default` profile (the
Linux trace's calls, ADR 0041), with the `observed:` lines printed by
`wine.observed`:

```
observed: 85 calls: read(0) write(1) open(2) close(3) stat(4) fstat(5) lstat(6) poll(7) lseek(8) mmap(9) mprotect(10) munmap(11) brk(12) rt_sigaction(13) rt_sigprocmask(14) rt_sigreturn(15) ioctl(16) pread64(17) writev(20) access(21) pipe(22) sched_yield(24) dup(32) dup2(33) getpid(39) socket(41) connect(42) accept(43) sendmsg(46) recvmsg(47) shutdown(48) bind(49) listen(50) socketpair(53) setsockopt(54) clone(56) fork(57) execve(59) exit(60) wait4(61) kill(62) uname(63) fcntl(72) ftruncate(77) getcwd(79) chdir(80) fchdir(81) rename(82) mkdir(83) unlink(87) readlink(89) chmod(90) umask(95) getrlimit(97) getrusage(98) sysinfo(99) getuid(102) setsid(112) sigaltstack(131) fstatfs(138) setpriority(141) prctl(157) arch_prctl(158) gettid(186) getxattr(191) fgetxattr(193) futex(202) sched_setaffinity(203) sched_getaffinity(204) getdents64(217) set_tid_address(218) clock_gettime(228) clock_getres(229) exit_group(231) epoll_ctl(233) tgkill(234) openat(257) epoll_pwait(281) epoll_create1(291) pipe2(293) prlimit64(302) getrandom(318) userfaultfd(323) membarrier(324) pwritev2(328)
observed: clone {4111, 7d0f00} fcntl {2, 3, 4, 6} prctl {f, 59616d61} madvise {}
observed: ioctl (class, request) {(0, 5413), (1, 5413), (2, 80086601), (2, 82307201), (5, 5413)}
observed: denied {(10, Some(5413)), (61, None), (143, None)}
```

(Numbers in the last three lines are hexadecimal; ioctl classes are
0 terminal, 1 file, 2 directory, 5 other. The refusals were TIOCGWINSZ
on a file and on another object, `getrlimit` (0x61) and `userfaultfd`
(0x143).)

## The rule

The profile is exactly what was observed, less the never-implemented
calls:

- **`userfaultfd` is left out.** It is never implemented (spec section
  7) and refused before any profile; Wine probes it and goes on without
  it, as on Linux.
- **What was refused under `default` is in,** because it was observed:
  `getrlimit`, and TIOCGWINSZ on a file and on another object. Keel
  answers each as Linux does where the object has no such request
  (ENOSYS for `getrlimit`, which Keel does not implement; ENOTTY for the
  ioctls), so the profile changes nothing Wine sees, and the audit log
  is left for refusals that mean something (ADR 0045).
- **Observed calls Keel does not implement are in,** marked "not
  implemented" below. They answer ENOSYS either way. Each note says what
  a handler would have to keep in mind, and a boot check
  (`wine.console_record`) fails once one gets a handler, so this record
  and its note are revisited before Wine can reach it.
- **The `default` profile's calls that were not observed are out:**
  `readv` (19), `select` (23), `sendto` (44) and `recvfrom` (45). On
  Linux, `sendto` and `recvfrom` were netlink (`syscall-inventory.md`),
  which Keel does not have.
- **The mechanism calls** (`exit`, `exit_group`, `rt_sigreturn`,
  `restart_syscall`) are in every profile (ADR 0041). `restart_syscall`
  was not observed: the kernel has a program make it only to resume an
  interrupted sleep (ADR 0033).

## System calls

Each row is an observed call: whether Keel implements it, and its
threat note, what authority it gives a process in a Wine compartment
and which right is checked. The full rules for each call are in
`syscalls.md`.

| Number | Name | On Keel | Threat note |
| --- | --- | --- | --- |
| 0 | `read` | implemented | Reads through a handle the process already holds, which must have READ. Reaches only files, devices, pipes and sockets the compartment was given or made. |
| 1 | `write` | implemented | Writes through a handle with WRITE. File growth is capped by the compartment's tmpfs quota; console output is filtered to text. |
| 2 | `open` | implemented | As `openat` from the process root: the lookup cannot leave the compartment's root (ADR 0012), launch-only images refuse opening for the init compartment only (ADR 0062), and the sealed base cannot be opened for writing (ADR 0061). |
| 3 | `close` | implemented | Drops one of the process's own handles. No authority beyond its own table. |
| 4 | `stat` | implemented | Reads a node's metadata by path from the process root. Reveals only names inside the compartment's root. |
| 5 | `fstat` | implemented | Metadata of a held handle, which must have STAT. |
| 6 | `lstat` | implemented | As `stat`, not following a last symbolic link. |
| 7 | `poll` | implemented | Waits on held handles; readiness is reported only for rights the handle has (SR-1). |
| 8 | `lseek` | implemented | Moves a held handle's offset; needs SEEK. |
| 9 | `mmap` | implemented | Maps memory into the process's own address space. File mappings need READ, PROT_EXEC needs MAP_EXEC, writable shared mappings need WRITE; writable and executable together is refused (SR-12); charged to the compartment's memory limit (ADR 0048). |
| 10 | `mprotect` | implemented | Changes protection of the process's own mappings; W+X refused (SR-12), PROT_EXEC on a file mapping needs MAP_EXEC. |
| 11 | `munmap` | implemented | Unmaps the process's own memory. |
| 12 | `brk` | implemented | Moves the process's own break; grows only into free user space. |
| 13 | `rt_sigaction` | implemented | Sets the process's own signal handlers. Wine's exception handling depends on SIGSEGV, SIGFPE and SIGILL handlers (ADR 0059). |
| 14 | `rt_sigprocmask` | implemented | Changes the calling thread's own signal mask; SIGKILL and SIGSTOP cannot be blocked. |
| 15 | `rt_sigreturn` | implemented | Mechanism (in every profile): returns from the thread's own signal handler. The frame is read from the thread's own stack; CS and SS are not taken from it. |
| 16 | `ioctl` | implemented | Requests on a held handle (STAT); which requests on which kind of object is the profile's ioctl list below, so a Wine process reaches no other device request. |
| 17 | `pread64` | implemented | Reads at an offset through a handle with READ. |
| 20 | `writev` | implemented | As `write`, from several buffers; WRITE. |
| 21 | `access` | implemented | Tests a path from the process root; reveals only whether a name inside the compartment exists and is executable. |
| 22 | `pipe` | implemented | Makes a pipe inside the process; its buffer is charged to the compartment (ADR 0048). Reaches nothing outside. |
| 24 | `sched_yield` | not implemented: ENOSYS | Would give up the CPU; Keel has no handler and answers ENOSYS. Wine and musl carry on (a yield is only a hint). A handler later must revisit this note. |
| 32 | `dup` | implemented | Copies a held handle; needs DUPLICATE. Rights are kept, never widened. |
| 33 | `dup2` | implemented | As `dup`, to a chosen number; DUPLICATE. |
| 39 | `getpid` | implemented | The process's own PID, numbered within the compartment. |
| 41 | `socket` | implemented | Makes a Unix socket (AF_UNIX only; Keel has no network family). Reaches only other sockets bound or connected inside the compartment. |
| 42 | `connect` | implemented | Connects to a Unix socket by a path from the process root, so only to a socket bound inside the compartment's own tree: wine's link to its wineserver. |
| 43 | `accept` | implemented | Takes a connection on a listening socket the process holds. |
| 46 | `sendmsg` | implemented | Sends on a held socket (WRITE); each descriptor passed needs DUPLICATE, so a handle crosses only to a peer inside the compartment, with its rights unchanged (ADR 0028). |
| 47 | `recvmsg` | implemented | Receives on a held socket (READ), including handles a peer passed. |
| 48 | `shutdown` | implemented | Shuts down a held socket. |
| 49 | `bind` | implemented | Names a Unix socket by a path in the compartment's own writable tree: wineserver's socket in its server directory. |
| 50 | `listen` | implemented | Lets a bound socket accept connections; backlog capped at 4096. |
| 53 | `socketpair` | implemented | Makes a connected socket pair inside the process. |
| 54 | `setsockopt` | implemented | Options on a held socket; unknown ones refused (SR-10). |
| 56 | `clone` | implemented | Starts a thread, or a vfork-style child for posix_spawn: only the two flag combinations below; namespace flags are refused in every profile. New processes stay in the compartment and count against its process limit. |
| 57 | `fork` | implemented | A child process in the same compartment, counted against its process limit (ADR 0042). |
| 59 | `execve` | implemented | Runs a program looked up from the process root, so only one inside the compartment's tree. Launch-only images refuse the init compartment only (ADR 0062). |
| 60 | `exit` | implemented | Mechanism (in every profile): ends the calling thread. |
| 61 | `wait4` | implemented | Waits for the process's own children. |
| 62 | `kill` | implemented | Signals a process; targets only in the caller's compartment (ESRCH otherwise, SR-2). |
| 63 | `uname` | not implemented: ENOSYS | Would report the kernel's name and version; Keel has no handler and answers ENOSYS, and Wine carries on. A handler later must revisit this note (it would reveal the host kernel's identity). |
| 72 | `fcntl` | implemented | The commands below only. F_SETFD and F_GETFL/F_SETFL change the held handle's own flags; F_SETLK takes a record lock, which needs READ or WRITE on the handle and is charged to the compartment (ADR 0048). |
| 77 | `ftruncate` | implemented | Resizes a file through a handle with WRITE; growth capped by the compartment's tmpfs quota. The sealed base's files cannot be opened for writing, so never resized (EROFS, ADR 0061). |
| 79 | `getcwd` | implemented | The working directory's path from the process root, so it names nothing outside the compartment's root. |
| 80 | `chdir` | implemented | Changes the working directory by a path from the process root. |
| 81 | `fchdir` | implemented | Changes the working directory to a held directory handle; ENUMERATE. |
| 82 | `rename` | implemented | Renames within the compartment's tree; nodes the sealed base laid cannot be renamed or renamed over (EROFS, ADR 0061). |
| 83 | `mkdir` | implemented | Makes a directory in the compartment's writable tree; counted against its tmpfs node quota. |
| 87 | `unlink` | implemented | Removes a name in the compartment's writable tree; a file or link the sealed base laid cannot be unlinked (EROFS, ADR 0061). |
| 89 | `readlink` | implemented | Reads a symbolic link's target inside the compartment's tree. |
| 90 | `chmod` | implemented | Changes mode bits in the compartment's writable tree; sealed base nodes refuse it (ADR 0061). Modes are not checked for access (SR-6), so the bits carry no authority. |
| 95 | `umask` | implemented | The process's own file-creation mask. |
| 97 | `getrlimit` | not implemented: ENOSYS | musl's getrlimit falls back to it because Keel's prlimit64 answers ENOSYS. Keel has no handler: ENOSYS, and Wine carries on with its defaults. A handler later must revisit this note. |
| 98 | `getrusage` | not implemented: ENOSYS | Would report resource use; Keel has no handler and answers ENOSYS, and Wine carries on. A handler later must revisit this note. |
| 99 | `sysinfo` | not implemented: ENOSYS | Would report system-wide memory and load, which would tell one compartment about others; Keel has no handler and answers ENOSYS. A handler later must report only the compartment's own figures (SR-2). |
| 102 | `getuid` | implemented | Always 0: processes are root inside their compartment and identity carries no authority (SR-6). |
| 112 | `setsid` | implemented | Makes the process a session leader inside its compartment (ADR 0030). |
| 131 | `sigaltstack` | implemented | Sets the calling thread's own alternate signal stack, which Wine's handlers run on. |
| 138 | `fstatfs` | implemented | Filesystem figures of a held handle's filesystem (tmpfs); no right needed beyond holding it. |
| 141 | `setpriority` | not implemented: ENOSYS | Would change a process's scheduling priority; Keel has no handler and answers ENOSYS. A handler later must keep targets in the compartment and within its CPU share (ADR 0042). |
| 157 | `prctl` | implemented | The two options below only, on the calling thread: PR_SET_NAME renames it; PR_SET_PTRACER is answered EINVAL (Keel has no ptrace). |
| 158 | `arch_prctl` | implemented | Sets or reads the calling thread's own FS and GS bases (the TEB under `gs` for Windows code); the base must be a user address. |
| 186 | `gettid` | implemented | The calling thread's own TID, numbered within the compartment. |
| 191 | `getxattr` | implemented | Checks only: tmpfs keeps no extended attributes, so after Linux's checks the answer is EOPNOTSUPP; the path is looked up from the process root. |
| 193 | `fgetxattr` | implemented | As `getxattr` on a held handle. |
| 202 | `futex` | implemented | Waits and wakes on the process's own memory (private and shared futexes). |
| 203 | `sched_setaffinity` | not implemented: ENOSYS | Would bind a thread to CPUs; Keel has no handler and answers ENOSYS, and Wine carries on. A handler later must revisit this note (CPU placement is the compartment's scheduler's). |
| 204 | `sched_getaffinity` | not implemented: ENOSYS | Would report which CPUs a thread may run on; Keel has no handler and answers ENOSYS, and Wine assumes one. |
| 217 | `getdents64` | implemented | Lists a held directory; ENUMERATE. |
| 218 | `set_tid_address` | implemented | Sets the calling thread's own clear-on-exit address. |
| 228 | `clock_gettime` | implemented | Reads a clock. Not traced on Linux (musl uses the vDSO there; Keel has none, ADR 0041). |
| 229 | `clock_getres` | not implemented: ENOSYS | Would report a clock's resolution; Keel has no handler and answers ENOSYS. A handler later must revisit this note. |
| 231 | `exit_group` | implemented | Mechanism (in every profile): ends the whole process. |
| 233 | `epoll_ctl` | implemented | Adds, changes or removes held handles in a held epoll set; readiness reported only for rights each has. |
| 234 | `tgkill` | implemented | Signals a thread; the TID must be in the caller's compartment (ESRCH). |
| 257 | `openat` | implemented | Opens by a path from the process root or a held directory handle (ENUMERATE, and CREATE with O_CREAT); cannot leave the root (ADR 0012); sealed base files cannot be opened for writing (ADR 0061). |
| 281 | `epoll_pwait` | implemented | Waits on a held epoll set with a temporary signal mask. |
| 291 | `epoll_create1` | implemented | Makes an epoll set inside the process. |
| 293 | `pipe2` | implemented | As `pipe`, with O_CLOEXEC and O_NONBLOCK. |
| 302 | `prlimit64` | not implemented: ENOSYS | Would read or set resource limits, of other processes too; Keel has no handler and answers ENOSYS, and musl then tries getrlimit. A handler later must keep targets in the compartment and limits within its manifest's. |
| 318 | `getrandom` | implemented | Bytes from the kernel's generator; no authority. |
| 324 | `membarrier` | not implemented: ENOSYS | Would order memory across the process's threads; Keel has no handler and answers ENOSYS, and Wine carries on. A handler later must revisit this note. |
| 328 | `pwritev2` | implemented | Writes at an offset through a handle with WRITE. |

## Operations

The multiplexer calls' operations, as the profile reads them
(`Profile::check`), and the ioctl requests by kind of object. Values
were checked against the Linux v6.12 uapi headers (ADR 0041).

| Call | Value | Meaning | Threat note |
| --- | --- | --- | --- |
| `clone` | 0x7d0f00 | musl's `pthread_create`: CLONE_VM, CLONE_FS, CLONE_FILES, CLONE_SIGHAND, CLONE_THREAD, CLONE_SYSVSEM, CLONE_SETTLS, CLONE_PARENT_SETTID, CLONE_CHILD_CLEARTID, CLONE_DETACHED | A thread of the calling process, sharing its address space and handles; counted against the compartment's limits. |
| `clone` | 0x4111 | musl's `posix_spawn`: CLONE_VM, CLONE_VFORK, SIGCHLD | A child in the same compartment that borrows the parent's memory until it executes; counted against the process limit. |
| `fcntl` | 0x2 | F_SETFD | The held handle's close-on-exec flag. |
| `fcntl` | 0x3 | F_GETFL | Reads the handle's status flags. |
| `fcntl` | 0x4 | F_SETFL | Changes only O_APPEND, O_NONBLOCK, O_DIRECT and O_NOATIME on the handle; never its access mode or rights. |
| `fcntl` | 0x6 | F_SETLK | A record lock on a held file (READ or WRITE for its kind), charged to the compartment; an image file's lock list is each compartment's own (ADR 0023, amended for F-0027). |
| `prctl` | 0xf | PR_SET_NAME | Renames the calling thread (its `comm`). |
| `prctl` | 0x59616d61 | PR_SET_PTRACER | Answered EINVAL: Keel has no ptrace to permit. |

`madvise` was not observed, so neither the call nor any advice is in
the profile.

| Class | Request | Meaning | Threat note |
| --- | --- | --- | --- |
| Terminal | 0x5413 | TIOCGWINSZ | Reads the terminal's window size. |
| File | 0x5413 | TIOCGWINSZ | Answered ENOTTY. |
| Other | 0x5413 | TIOCGWINSZ | Answered ENOTTY. Other is any object that is not a terminal, a pipe, a socket, or a tmpfs file or directory: a device such as `/dev/null`, a `/proc` file, an eventfd or an epoll set. |
| Directory | 0x80086601 | FS_IOC_GETFLAGS | Answered ENOTTY by tmpfs, as by a Linux filesystem without inode flags. |
| Directory | 0x82307201 | VFAT_IOCTL_READDIR_BOTH | Answered ENOTTY: tmpfs is not FAT. |
