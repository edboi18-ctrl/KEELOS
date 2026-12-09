# ADR 0059: Windows exception handling under Wine on Keel

Status: accepted (owner, 2026-12-08: "Go ahead with P4-T9", after
choosing Clang in Docker to build the program and a thrown C++ exception
for the C++ case; Phase 4, P4-T9). Builds on ADR 0057 (`hello-crt.exe`)
and ADR 0020 (signal delivery).

## Context

- **P4-T9:** "a Windows program that triggers and catches an access
  violation with SEH (`__try/__except`) and a C++ `try/catch`.
  Exercises the signal path end to end."
- **The path:** a faulting instruction is a CPU exception; Keel delivers
  it to Wine as a signal (SIGSEGV for a page fault, SIGFPE for #DE);
  Wine's handler (dlls/ntdll/unix/signal_x86_64.c) builds a Windows
  `EXCEPTION_RECORD` from the signal and its saved context and dispatches
  it to the program's handlers, unwinding through `__finally` blocks and
  C++ frames. For an access violation it takes
  `ExceptionInformation[0] = (ERROR_sig >> 1) & 0x09` (the page-fault
  error code Keel saves as `err`: 0 read, 1 write, 8 instruction fetch)
  and `ExceptionInformation[1] = si_addr` (lines 2433-2434); for SIGFPE
  `FPE_INTDIV` gives `EXCEPTION_INT_DIVIDE_BY_ZERO` (lines 2531-2532).
- **GCC has no `__try`:** the pinned MinGW-w64 GCC 15.2.0 rejects it
  ("'__try' undeclared"). Clang 22.1.3 compiles it with
  `-fms-extensions` for the MinGW-w64 target; its documentation says
  structured exceptions "mostly work on x86 and x64", except that a
  hardware fault in the same function as its `__try` cannot be caught.
- **C++ `catch` does not catch an access violation** without MSVC's
  `/EHa` (Microsoft, "/EH (Exception handling model)").

## Decision

- **The program is a fixture, `fixtures/seh`** (`seh.cpp`), built in
  Docker on the pinned Alpine 3.24.4 image with `clang22` 22.1.3-r2 and
  `lld22` 22.1.3-r0, against the MinGW-w64 headers, CRT, libstdc++,
  libgcc and winpthreads the Wine build pins; reproducible (a
  `--no-cache` rebuild gives the same bytes). Its five checks, a line
  each:
  - a write to 0x10: `EXCEPTION_ACCESS_VIOLATION` (0xC0000005), kind 1,
    address 0x10;
  - a read from 0x20: the same, kind 0, address 0x20;
  - a fault unwinding past a `__finally` in a callee: the `__finally`
    runs, the caller's `__except` catches it;
  - an integer division by zero: `EXCEPTION_INT_DIVIDE_BY_ZERO`
    (0xC0000094);
  - a C++ exception thrown in a callee and caught by the caller, with a
    local object's destructor run while unwinding (owner's choice: the
    access violation is the SEH checks' job).
  Each fault is in its own non-inlined function (Clang's limitation),
  and the division stores its quotient to a `volatile` object: with the
  quotient discarded, Clang removed the division and no exception
  happened (found under Wine on Linux).
- **Its licences go with it:** MinGW-w64's runtime notice, the
  winpthreads notice (MIT and a BSD-style notice), both from the mingw-w64
  v14.0.0 release Alpine builds; libstdc++ and libgcc under the GCC
  Runtime Library Exception (texts in `fixtures/libgcc/`).
- **It runs from Wine's base image,** `/apps/wine/test/seh.exe`, by
  `/apps/wine-seh.toml`. Boot test `wine.seh` (`wine_run`, ADR 0057): every
  Wine process ends and keel-launch returns 0, which the program returns
  only when all five checks pass. xtask requires its six lines on phase 4
  serial.

## Evidence

- **Linux first:** under the pinned Wine in the same Alpine image with
  Keel's environment for Wine, all six lines and exit 0.
- **Keel:** `cargo xtask test --phase 4`: `wine.seh` passes and xtask
  finds the six lines. No kernel change was needed: Keel's page-fault and
  #DE signals already carry what Wine reads.
- **Mutations** (each in Keel's signal delivery, `linux-abi/src/signal.rs`,
  one phase 4 boot each; only `wine.seh` fails, the other eight pass):
  - the page fault's saved error code without its write bit: the write
    fault reads as a read, status 2;
  - `si_addr` 0 instead of the fault address: status 2;
  - `FPE_INTOVF` instead of `FPE_INTDIV` for #DE: Wine raises another
    exception code, status 5.
- **Sources checked:** Microsoft Learn (try-except and try-finally
  statements, `EXCEPTION_RECORD`, `GetExceptionCode`, `/EH`), Clang's
  MSVC compatibility page, the pinned mingw-w64 headers (`winnt.h`
  lines 1455 and 1471, `minwinbase.h` lines 334 and 346), Wine 11.0's
  `signal_x86_64.c`.

## Not yet covered

- **Catching an access violation with C++ `catch(...)`** needs MSVC
  `/EHa`; not built.
- **Instruction-fetch faults** (kind 8, DEP) and other exception codes
  (breakpoints, illegal instructions, stack overflow) are not tested.
- **P4-T10**, the performance baseline (`echo hello` from a warm prefix,
  Linux against Keel under the same QEMU settings), is next.
