# seh.exe (Phase 4, P4-T9)

A Windows x64 console program (`seh.cpp`) that tests exception handling
end to end. It faults on purpose and catches each fault with its own
handlers, which under Wine exercises the whole path from a CPU exception
through the kernel's signal delivery to Wine's Windows exception
dispatch. One line per check:

| Check | What happens | Expected line |
|---|---|---|
| Write fault | a store to 0x10, caught by `__try`/`__except` | `seh: write fault caught 1 code 0xc0000005 kind 1 address 0x10` |
| Read fault | a load from 0x20, likewise | `seh: read fault caught 1 code 0xc0000005 kind 0 address 0x20` |
| `__finally` | a fault inside a `__try`/`__finally` in a callee, caught by the caller: the `__finally` runs while unwinding | `seh: finally ran 1, caught 1` |
| Divide by zero | an integer division by zero (`#DE`), caught by `__try`/`__except` | `seh: divide by zero caught 1 code 0xc0000094` |
| C++ exception | `throw std::runtime_error` in a callee, caught by the caller; a local object's destructor runs while unwinding | `cxx: caught 1, destructor ran 1` |

Then `seh: all passed` and exit status 0. A failed check exits 2 to 6.

The exception code, `ExceptionInformation[0]` (0 read, 1 write) and
`ExceptionInformation[1]` (the address) are as Microsoft documents them
(`EXCEPTION_RECORD`, `try-except statement`, `try-finally statement`);
the codes' values are from the pinned MinGW-w64 headers (`winnt.h`:
`STATUS_ACCESS_VIOLATION` 0xC0000005, `STATUS_INTEGER_DIVIDE_BY_ZERO`
0xC0000094; `minwinbase.h` maps the `EXCEPTION_` names to them).

## Why Clang

GCC has no `__try`/`__except`/`__finally` (the pinned
`x86_64-w64-mingw32-gcc` 15.2.0: "'__try' undeclared"). Clang compiles
them with `-fms-extensions` for the MinGW-w64 target. Clang's own
documentation (MSVCCompatibility.html) says structured exceptions "mostly
work on x86 and x64", but an asynchronous exception (a hardware fault)
raised in the same function as its `__try` cannot be caught, so each fault
is in a separate, non-inlined function. A C++ `catch` does not catch an
access violation without MSVC's `/EHa` (Microsoft, "/EH"), so the C++
check throws a C++ exception (owner's choice, 2026-12-08).

The division writes its quotient to a `volatile` object: when the quotient
was discarded, Clang removed the call (a division has no side effect in
C++), and the check saw no exception.

## Build

Needs Docker (Docker Desktop on Windows, or Docker in WSL/Linux).

    .\build.ps1        # Windows PowerShell
    ./build.sh         # Linux or WSL

The image is pinned by digest (`alpine:3.24.4@sha256:f59abe65...71bf`),
and the packages by version: `clang22` 22.1.3-r2 and `lld22` 22.1.3-r0,
and the MinGW-w64 packages the Wine build pins in
`wine/build/packages.lock` (`mingw-w64-gcc` 15.2.0-r0 for libstdc++ and
libgcc, its binutils, and the 14.0.0-r0 CRT, headers and winpthreads).
The Dockerfile explains each flag. The build writes `out/seh.exe`,
`out/packages.txt` and `out/seh.sha256`.

## Reference build

`seh.exe` (SHA-256 in `seh.sha256`), built 2026-12-08 in this
repository's Linux container; a second build with `--no-cache` gave the
same bytes. `packages.txt` lists the exact packages. It imports only
`KERNEL32.dll` and the Universal C Runtime (`api-ms-win-crt-*`), and its
PE time stamp is zero. `cargo xtask` checks the hash before putting it in
the phase 4 image at `/apps/wine/test/seh.exe`.

Under Wine on Linux (the pinned Wine tree and prefix template, in the same
Alpine image, with Keel's environment for Wine): all six lines, exit 0.

## Licences of what the binary contains

- `seh.cpp`: this repository's licence (MIT OR Apache-2.0).
- The MinGW-w64 runtime start-up code: `LICENSE-MinGW-w64-runtime.txt`,
  MinGW-w64's notice file for programs statically linked against its
  runtime.
- winpthreads, linked statically because MinGW-w64's libstdc++ is built
  on it: `LICENSE-winpthreads.txt` (MIT, with a BSD-style notice for parts
  derived from Lockless Inc.'s code), from
  `mingw-w64-libraries/winpthreads/COPYING`.
- Both notices are from the mingw-w64 v14.0.0 release,
  `mingw-w64-v14.0.0.tar.bz2`, SHA-512 `17378a0e...a8bb6d` as Alpine's
  `community/mingw-w64-crt` and `mingw-w64-winpthreads` APKBUILDs record
  it (3.24-stable). Each requires its notice to go with binaries.
- libstdc++ and libgcc, linked statically: GPL-3.0-or-later with the GCC
  Runtime Library Exception 3.1, which permits distributing the compiled
  program under any terms; the texts are in `fixtures/libgcc/`.
- Clang and LLD add no runtime code of their own here: libstdc++, libgcc
  and the MinGW-w64 libraries provide the run-time support.

The binary is used only by tests and is not part of release images.
