# ADR 0057: a C program with the C runtime under Wine on Keel

Status: accepted (owner, 2026-12-07: "Let's continue on", after P4-T6;
Phase 4, P4-T7). Builds on ADR 0056 (`wine cmd /c echo hello`).

## Context

- **P4-T7:** run `hello-crt.exe`, "a normal C program built with
  MinGW-w64 or MSVC that uses `printf`, `malloc`, file I/O, and a second
  thread". The spec's P4-T2 also asks for it under Wine on Linux first.
- **No such program existed.** The Phase 2 `hello-console.exe` has no C
  runtime at all.

## Decision

- **The program is a fixture, `fixtures/hello-crt`:** `hello-crt.c`
  checks `printf`, a 1 MiB `malloc` block written and read back, a file
  in the temporary directory written, read back and removed with stdio, and a second
  thread (`CreateThread`) joined with its exit code; one line per check,
  exit 0 only when all pass.
- **It is built with the Wine build's own cross-compiler:** a Dockerfile
  on the pinned Alpine 3.24.4 image installs the MinGW-w64 packages at
  the versions `wine/build/packages.lock` pins (`mingw-w64-gcc`
  15.2.0-r0 and its binutils, CRT, headers and winpthreads), records
  every installed package in `packages.txt`, and links with
  `--no-insert-timestamp`. The checked-in `.exe` is the reference build;
  `xtask` checks its SHA-256. It uses the Universal C Runtime
  (`api-ms-win-crt-*`, which Wine provides through `ucrtbase.dll`).
- **Its licences go with it:** MinGW-w64's own notice file for programs
  statically linked against its runtime
  (`LICENSE-MinGW-w64-runtime.txt`, from the v14.0.0 release whose
  SHA-512 Alpine's APKBUILD records), and the GCC Runtime Library
  Exception for libgcc (texts in `fixtures/libgcc/`).
- **It runs from Wine's base image:** `/apps/wine/test/hello-crt.exe`,
  so Wine sees `/test/hello-crt.exe`; `/apps/wine-crt.toml` (made by
  `wine::manifest` like the others) runs `wine /test/hello-crt.exe`.
- **The boot test `wine.crt`** runs it through keel-launch with the same
  checks as `wine.hello`, now one function, `wine_run`: every Wine
  process ends within four minutes, keel-launch returns 0 (so every
  check passed), and the ephemeral root is removed.
- **xtask checks the program's five lines on serial,** as a terminal
  would show them. Wine's console host draws its screen buffer on a
  terminal instead of passing text through (programs/conhost/conhost.c):
  after the first line it sent one character per update, each wrapped
  in hide and show cursor codes, and drew each space as erase-to-end
  (`ESC[K`, `update_output` line 396) then cursor-right (`ESC[1C`,
  `set_tty_cursor` line 233). Stripping the codes gave
  `hello-crt:mallocok`. `as_shown` now applies cursor-right,
  cursor-left, erase-in-line, carriage return and backspace (ECMA-48
  CUF, CUB, EL), drops the other codes, and reads skipped cells as
  spaces.

## Evidence

- **Linux first (P4-T2):** in the same Alpine image, with the pinned Wine
  tree and prefix template and Keel's environment for Wine (`wine::ENV`),
  `wine /hello-crt.exe` printed all five lines and exited 0.
- **Keel:** boot test `wine.crt` passes, and serial shows all five
  lines (`cargo xtask test --phase 4`).
- **No kernel change was needed.** Wine's calls during the run that Keel
  does not implement are the ten ADR 0056 lists, each logged once:
  `uname`, `sysinfo`, `setpriority`, `sched_yield`,
  `sched_setaffinity`, `sched_getaffinity`, `prlimit64`, `membarrier`,
  `getrusage`, `clock_getres`.
- Mutations:
  - a build of the program whose thread returns 8 instead of 7:
    `wine.crt` fails, keel-launch returning `(4, None)` (the thread
    check's status);
  - the codes only stripped, not applied (`as_shown` as ADR 0056 had
    it): xtask fails, `expected line "hello-crt: malloc ok" not on
    serial` (the first run, which found the problem).
- Host test `qemu::tests::shown_lines_drop_neutralised_terminal_codes`:
  the line as hello-crt's reached serial, cursor-right padding,
  backspace, cursor-left with erase, carriage return, and a code cut off
  at the end.
- Reproducible build: a second `--no-cache` build gave the same SHA-256.

## Not yet covered

- **The fixture's build in this repository's container** needed the
  network proxy's CA added to the build (a local copy of the Dockerfile,
  not committed); on the owner's machine the recipe runs as it is.
- **The missing calls** above are still to be implemented (all but
  `setpriority` are on the spec's list of calls to implement); none has
  stopped a program so far.
- **P4-T8** (the Phase 2 `hello-console.exe` under Wine, retiring
  `peldr` from the default image) is next.
