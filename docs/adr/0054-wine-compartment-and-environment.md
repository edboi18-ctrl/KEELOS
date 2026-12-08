# ADR 0054: Wine's compartment root and environment

Status: accepted (owner, 2026-12-06: "Go ahead with P4-T4"; Phase 4,
P4-T4). Builds on ADR 0053 (Wine in the phase 4 image), ADR 0046
(layered roots), ADR 0040 (manifests) and ADR 0041 (allowlist profiles).

## Context

- **P4-T4** asks for Wine's environment on Keel: `HOME`, `WINEPREFIX`,
  `WINEDEBUG`, `TMPDIR`, a writable `/tmp`, and a passwd entry if the
  trace shows a lookup.
- **The trace shows one.** Every Wine process in the build's trace opens
  `/etc/passwd` after `getuid()`.
- **Every Wine run goes through keel-launch** with a manifest (P4-S2), so
  the environment and the root are a manifest's `env` and `[root]`.
- **Wine 11.0's own checks** (sources read at the pinned tag):
  - `set_home_dir` (dlls/ntdll/unix/loader.c, lines 406-426) calls
    `getpwuid` only when `HOME` or `USER` is unset. Docker sets `HOME`
    but no `USER`: that is the trace's lookup.
  - `set_config_dir` (same file) takes `WINEPREFIX`, which must be
    absolute.
  - `setup_config_dir` (dlls/ntdll/unix/server.c) refuses a prefix not
    owned by the caller's uid (line 1346).
  - The server directory is `/tmp/.wine-<uid>/server-<dev>-<ino>`
    (server.c line 1311; server/request.c line 647), whatever `TMPDIR`
    says, and must also be the caller's (server.c line 1420).
  - Wine's programs name `/lib/ld-musl-x86_64.so.1` as their interpreter
    and `libc.musl-x86_64.so.1` as a library (`readelf` of the pinned
    tree); `ntdll.so` also needs `libgcc_s.so.1`.

## Decision

- **Wine has a compartment root of its own,** instead of lying at the
  system root:
  - `/apps/wine`, the base image: the Wine tree at `opt/wine`, musl's
    dynamic linker at `lib/ld-musl-x86_64.so.1` with the link
    `lib/libc.musl-x86_64.so.1 -> ld-musl-x86_64.so.1` (as Alpine has
    it), and empty `tmp` and `dev`. The linker is the musl-dynamic
    fixture's, musl 1.2.6-r3, from the same pinned Alpine image Wine was
    built in.
  - `/apps/wine-prefix`, laid over it: the prefix template at
    `home/wine/.wine`.
  - A manifest lays both as read-only images under a private tree
    (ADR 0046). `/tmp` and the prefix are then the compartment's own and
    writable; a template file is copied up when written.
- **The environment** (`xtask/src/wine.rs`, `ENV`), in every Wine
  manifest:
  - `HOME=/home/wine` and `USER=wine`: with both set Wine never calls
    `getpwuid`, so **no passwd entry** is needed and none is added.
  - `WINEPREFIX=/home/wine/.wine`, where the template is laid.
  - `WINEDEBUG=-all`, as the trace ran; bring-up runs turn channels on.
  - `TMPDIR=/tmp`, as the spec lists it. Wine's server directory is under
    `/tmp` regardless.
  - `PATH=/opt/wine/bin`.
- **Ownership holds without anything special:** Keel's processes run as
  uid 0 and files report uid 0, so the prefix and the server directory
  are the caller's.
- **The manifests are generated** by `wine::manifest` from that one list;
  the phase 4 image carries `/apps/wine-env.toml`, the environment check.

## Evidence

- Boot test `wine.env` (phase 4): keel-launch runs `/apps/wine-env.toml`
  (an ephemeral root over `/apps/wine` and `/apps/wine-prefix`) with
  launchprobe's `wineenv` mode, which checks, inside the compartment:
  - the environment is exactly the six entries;
  - `getuid()` is 0 and owns `/home/wine/.wine`, a directory;
  - `system.reg` starts with Wine's registry header;
  - `.update-timestamp` in the prefix can be written (copy-up);
  - `/tmp/.wine-0` can be made, mode 0700, owned by the caller, with a
    file in it;
  - `/opt/wine/bin/wineserver` is a 0755 file, and
    `/lib/libc.musl-x86_64.so.1` is the dynamic linker (same inode);
  - and the ephemeral root is gone afterwards.
- Mutations, each caught by its own status: no `USER` in the
  environment (80), no libc link (87), no `/tmp` in the base (84). The
  host test `wine::tests::the_manifest_carries_the_environment` parses
  the manifest with keel-launch's parser and fails if launchprobe expects
  another environment.
- Found on the way: the check first removed its directory with `rmdir`,
  which the manifest's `default` allowlist refuses (ENOSYS). That list is
  the calls of Wine's trace (ADR 0041), and Wine never calls `rmdir`
  there; the check now uses only calls Wine does.

## Not yet covered

- **`libgcc_s.so.1`** is not in the root: `ntdll.so` needs it, so
  `wine` itself (P4-T6) does; `wineserver` (P4-T5) does not. It comes
  from Alpine's `libgcc` 15.2.0-r5, pinned in `wine/build/packages.lock`.
- **The manifest that runs Wine** (P4-T5 on) uses the same root and
  `ENV`; only the environment check exists so far.

## Amended: P4-T6 (2026-12-07)

ADR 0056 adds `/usr/lib/libgcc_s.so.1` to `/apps/wine` (Alpine's, a
fixture) and a seventh entry to `ENV`,
`WINEDLLOVERRIDES=winebus.sys,winehid.sys,winebth.sys,wineusb.sys=d`,
which turns off the driver host's drivers (their pool needs W+X memory).
`wine.env` checks the seven entries.
