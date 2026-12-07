# hello-crt.exe (Phase 4, P4-T7)

A normal C program for Windows x64 (`hello-crt.c`), built with
MinGW-w64, that Wine runs on Linux and on Keel. It checks, printing one
line each:

- `printf` (with a number and a string);
- `malloc`: 1 MiB, every byte written and read back;
- file I/O: a file in the temporary directory (`GetTempPathA`: `TMP`,
  then `TEMP`; Wine's prefix sets both) written with `fopen` and
  `fwrite`, read back with `fread`, compared and removed;
- a second thread (`CreateThread`), joined with `WaitForSingleObject`,
  whose sum (5050) and exit code (7) the first thread checks.

It ends with `hello-crt: all passed` and exit status 0; a failed check
prints `... FAILED` and exits 2, 3 or 4.

## Build

Needs Docker (Docker Desktop on Windows, or Docker in WSL/Linux).

    .\build.ps1        # Windows PowerShell
    ./build.sh         # Linux or WSL

The image is pinned by digest (`alpine:3.24.4@sha256:f59abe65...71bf`),
and the compiler packages by version: the MinGW-w64 packages the Wine
build pins in `wine/build/packages.lock` (`mingw-w64-gcc` 15.2.0-r0,
`mingw-w64-binutils` 2.45.1-r0, `mingw-w64-crt`, `-headers` and
`-winpthreads` 14.0.0-r0). The build writes `out/hello-crt.exe`,
`out/packages.txt` and `out/hello-crt.sha256`. `-Wl,--no-insert-timestamp`
leaves the PE header's time stamp zero, so the output does not depend on
when it was built.

## Reference build

`hello-crt.exe` (19,456 bytes), SHA-256
`2b8c76a60bd4db85c1e2a147c3236345d33df0aa4f0853ecca12959de55e1cb0`
(`hello-crt.sha256`), built 2026-12-07 in this repository's Linux
container; a second build with `--no-cache` gave the same hash.
`packages.txt` lists the exact packages. `cargo xtask` checks the hash
before putting the file in the phase 4 image, at
`/apps/wine/test/hello-crt.exe`.

It uses the Universal C Runtime: the C library through the
`api-ms-win-crt-*` DLLs (which Wine provides through `ucrtbase.dll`)
and `KERNEL32.dll` (`llvm-objdump -p`). Subsystem Windows CUI.

Under Wine on Linux (the pinned Wine tree and prefix template, in the
same Alpine image, with Keel's environment for Wine, `xtask/src/wine.rs`
`ENV`): all five lines, exit 0.

## Licences of what the binary contains

- `hello-crt.c`: this repository's licence (MIT OR Apache-2.0).
- The MinGW-w64 runtime start-up code linked into every MinGW-w64
  program: its notices are in `LICENSE-MinGW-w64-runtime.txt`, the
  file MinGW-w64 provides for binaries "statically linked against the
  MinGW-w64 runtime" (`COPYING.MinGW-w64-runtime/COPYING.MinGW-w64-runtime.txt`
  of the mingw-w64 v14.0.0 release; `mingw-w64-v14.0.0.tar.bz2`, SHA-512
  `17378a0e...a8bb6d` as Alpine's `community/mingw-w64-crt` APKBUILD
  records it, 3.24-stable). Its ZPL-2.1 requires the notice to go with
  the binary.
- GCC's runtime support (`libgcc`, linked statically): the GCC Runtime
  Library Exception 3.1, which permits distributing the compiled program
  under any terms; its text is in `fixtures/libgcc/`.

The binary is used only by tests and is not part of release images.
