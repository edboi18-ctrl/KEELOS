# hostile.exe (Phase 4, P4-S4 and P4-S5)

A Windows x64 console program (`hostile.c`), built with MinGW-w64, that
tries to get out of its Wine compartment and to find another one. It is
Keel-only: on Linux most of its attempts would succeed, so it has no
Linux reference run. The phase 4 boot tests `wine.hostile` and
`wine.twins` run it (ADR 0064).

Its modes (`argv[1]`):

- **`escape`:** the escape suite from PE code (ADR 0047's attempts that
  apply to a Wine compartment), by the `syscall` instruction in the
  program's own code, which Wine never sees; Win32 process and file
  enumeration; and every way at the neighbour: its PIDs, its files, its
  abstract sockets and its named objects. Exit 0, or the number of the
  first check that failed.
- **`neighbour`:** what the escape attempts aim at. Makes its markers,
  writes `/keel-ready`, waits for `/keel-exit`, and checks that nothing
  reached it.
- **`twin a`, `twin b`:** one of two compartments run at once. Makes its
  markers and a child process, writes `/keel-ready`, waits for
  `/keel-go`, looks for the other twin by every route, writes
  `/keel-done` and waits for `/keel-exit`.
- **`child a`, `child b`:** a twin's child; waits for `/keel-exit`.

The kernel test writes `/keel-go` and `/keel-exit` into each
compartment's private root from outside, so the two compartments never
need a way to reach each other.

A failed check writes `hostile: <mode>: check N: got R` to the Linux
standard output (fd 1, the console) with a direct `write(2)`; success
writes `hostile: <mode>: all checks passed`, which xtask expects on
serial.

## The system-call stub

`sys6` in `hostile.c` is the only assembly: one `syscall` instruction in
GCC extended asm. Its comment gives the reasoning register by register,
from these sources:

- syscall(2), Linux man-pages, "Architecture calling conventions":
  x86-64 takes the number in `rax`, arguments in `rdi`, `rsi`, `rdx`,
  `r10`, `r8`, `r9`, and returns in `rax`;
- Intel SDM, SYSCALL: the instruction saves the return address in `rcx`
  and RFLAGS in `r11` (both are clobbers); Keel returns every other
  register as it found it (`docs/syscalls.md`);
- GCC, Machine Constraints (x86): `a`, `D`, `S`, `d`; GCC, Local
  Register Variables: the supported way to put an asm operand in `r10`,
  `r8`, `r9`;
- Microsoft, x64 software conventions: `rdi` and `rsi` are nonvolatile
  under the Windows ABI. The compiler saves and restores them around
  the asm (checked in the built program: `objdump -d` shows
  `push %rdi; push %rsi` before the first `syscall` and the arguments
  moved from `rcx` and `rdx`).

Every value is `int64_t`: Windows' `long` is 32 bits. The program's Linux
constants carry an `LX_` prefix, as MinGW's headers define some of the
same names (the errno values) with Windows' meanings.

`int $0x80` and `sysenter` (each two bytes, `cd 80` and `0f 34` in the
built program) are run under a vectored exception handler that skips
them: each must fault, never act as a system call. `eax` holds 20, the
32-bit `getpid`, so even if one ran it would do nothing.

## Build

Needs Docker (Docker Desktop on Windows, or Docker in WSL/Linux).

    .\build.ps1        # Windows PowerShell
    ./build.sh         # Linux or WSL

The recipe is `fixtures/hello-crt`'s: the image pinned by digest, the
MinGW-w64 packages the Wine build pins (`mingw-w64-gcc` 15.2.0-r0,
`mingw-w64-binutils` 2.45.1-r0, `mingw-w64-crt`, `-headers` and
`-winpthreads` 14.0.0-r0), `-Wall -Wextra -Werror`, no time stamp in
the PE header, and `-lpsapi` for `EnumProcesses`.

## Reference build

`hostile.exe` (32,768 bytes), SHA-256
`82311e7aa3d4d06655ccb4fe8a2f544cd62f0f83a64efa4d0b6bdb93c62656b0`
(`hostile.sha256`), built 2026-12-12 in this repository's Linux
container; a second build with `--no-cache` gave the same bytes and the
same `packages.txt`. `cargo xtask` checks the hash before putting the
file in the phase 4 image, at `/apps/wine/test/hostile.exe`.

It imports `KERNEL32.dll` (with `K32EnumProcesses`, which `psapi.h`
names `EnumProcesses` at `PSAPI_VERSION` 2) and the Universal C
Runtime's `api-ms-win-crt-*` DLLs (`objdump -p`). Subsystem Windows CUI.

## Licences of what the binary contains

- `hostile.c`: this repository's licence (MIT OR Apache-2.0).
- The MinGW-w64 runtime start-up code: `LICENSE-MinGW-w64-runtime.txt`,
  as for `fixtures/hello-crt` (its README gives the file's origin).
