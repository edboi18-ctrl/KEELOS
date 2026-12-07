# ADR 0055: wineserver alone on Keel

Status: accepted (owner, 2026-12-06: "Merge it into main once CI passes,
then start P4-T5"; Phase 4, P4-T5). Builds on ADR 0054 (Wine's
compartment root and environment).

## Context

- **P4-T5:** bring up `wineserver` alone. It should start, create its
  socket and lock file, and idle in its poll loop, using its debug
  output and Keel's unimplemented-syscall log.
- **Wine 11.0's server** (sources read at the pinned tag):
  - `open_master_socket` (server/request.c, line 842) opens `/dev/null`
    to fill fds 0 to 2, makes the server directory, and, in the
    foreground, takes the lock (`acquire_lock`, line 764: a write lock on
    `lock`) and binds and listens on `socket`.
  - Its main loop (`main_loop_epoll`, server/fd.c, line 579) waits in
    `epoll_wait`, or `epoll_pwait2` when built with it; musl has no
    `epoll_pwait2`, and musl makes `epoll_wait` as `epoll_pwait`. The
    Linux trace has 21,526 `epoll_pwait` calls and no `epoll_pwait2`.
  - The loop wakes every 16 ms: `get_next_timeout` returns
    `user_shared_data_timeout`, 16 ms (server/fd.c, lines 356 and 898),
    to keep the time in the shared user data current. The Linux trace
    shows those 16 ms timeouts too.
  - With no client it never exits: the exit timer is armed only when the
    last client process ends (`process_died`, server/process.c, line
    610).

## Decision

- **A manifest runs it:** `/apps/wine-server.toml`, made by
  `wine::manifest` like the environment check: `/opt/wine/bin/wineserver
  -f -p -d1` (foreground, persistent, debug level 1) in Wine's
  compartment, an ephemeral root, with `/dev/null` granted.
- **The boot test `wine.server`** launches it through keel-launch and:
  - waits (up to two minutes under TCG) for `lock`, a file, and
    `socket`, a socket, in `/tmp/.wine-0/server-<dev>-<ino>/` of the
    compartment's root;
  - samples its threads every 50 ms for 2 s with the scheduler's
    per-thread system-call record (on while the slow-call log is, ADR
    0047's stall diagnostics): each must always be inside `epoll_pwait`,
    blocked, sleeping or ready (its timeout fired, waiting for the CPU);
  - counts the system calls meanwhile: fewer than 1,000 a second (62.5
    wake-ups a second and a few calls each; about 176 a second
    measured);
  - kills its compartment (it would run for ever) and checks keel-launch
    removed the root.
- **xtask checks the server's own line:** a phase 4 serial line must
  start with `wineserver: starting (pid=`, which `-d1` prints.
- **`process::compartment_running(exe)`** finds the compartment a
  program runs in, so a kernel test can stop what it started through
  keel-launch.

## Evidence

- `cargo xtask test --phase 4`: `wine.server` passes; serial shows
  `wineserver: starting (pid=1)`.
- Mutations:
  - `epoll_pwait` with every positive timeout made zero (a spinning
    loop): 47,263 system calls a second and the thread outside the call;
    `wine.server` fails;
  - no `-d1`: xtask fails, the starting line is missing.
- Host test `wine::tests::the_manifest_carries_the_environment` also
  checks the manifest grants `/dev/null`.

## Findings: calls Keel does not implement, which Wine tolerates

Keel's log shows two, each once:
- **`prlimit64(0, RLIMIT_NOFILE, NULL, &old)`:** `init_limits`
  (server/main.c, line 221) reads the open-file limit to raise the soft
  limit to the hard one. ENOSYS: it keeps what it has. Keel's handle
  limit is per compartment (ADR 0042).
- **`setpriority(PRIO_PROCESS, 1, -20)`:** `init_threading`
  (server/thread.c, line 239) probes whether it may raise priorities. On
  failure it does not use them.

Neither stops the server. Whether Keel should implement them (read-only
limits; priorities, which its fair scheduler does not have) is left for
when a Wine client needs them.

## Not yet covered

- **No client connects** yet: P4-T6 runs `wine cmd /c echo hello`, which
  needs `libgcc_s.so.1` in the root (ADR 0054).

## Amended: a client connects (2026-12-07)

ADR 0056 runs `wine cmd /c echo hello` (P4-T6), whose clients start and
use this server.
