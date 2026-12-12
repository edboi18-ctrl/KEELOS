# pipes.exe (Phase 4 acceptance)

A Windows x64 console program (`pipes.c`), built with MinGW-w64, for
the Phase 4 acceptance test "a test that spawns a child Windows process
and reads its output through a pipe". Wine runs it on Linux and on Keel,
and the two outputs must be the same.

The parent:

- makes two anonymous pipes (`CreatePipe`), one for the child's standard
  output and error and one for its standard input, and clears the
  inherit flag on its own ends (`SetHandleInformation`);
- starts itself as the child (`CreateProcessA` with
  `STARTF_USESTDHANDLES` and inherited handles), and closes its copies of
  the child's ends, so the output ends when the child does;
- writes `ping` to the child's input and closes it;
- reads the child's output with `ReadFile` until the pipe is broken
  (`ERROR_BROKEN_PIPE`), and prints each line it read;
- checks a 100,000-byte block byte by byte, and the child's exit code
  (`GetExitCodeProcess`, 7).

The child writes three lines, then what it read from its input (`stdin
said ping`), then the block, which is more than a pipe holds, so the
child must wait for the parent to read. It writes with `WriteFile`, not
`printf`, whose text mode would turn `\n` into `\r\n`.

Output, on Linux and on Keel:

    pipes: child started
    pipes: read: child: hello from the child process
    pipes: read: child: second line
    pipes: read: child: third line
    pipes: read: child: stdin said ping
    pipes: read: child: sending 100000 bytes
    pipes: block of 100000 bytes, all as sent
    pipes: child exit code 7
    pipes: all passed

Exit 0; a failed check prints `pipes: ... FAILED (error N)` and exits
with its number (10 to 22).

## Build

Needs Docker (Docker Desktop on Windows, or Docker in WSL/Linux).

    .\build.ps1        # Windows PowerShell
    ./build.sh         # Linux or WSL

The recipe is `fixtures/hello-crt`'s: the image pinned by digest, the
MinGW-w64 packages the Wine build pins (`mingw-w64-gcc` 15.2.0-r0,
`mingw-w64-binutils` 2.45.1-r0, `mingw-w64-crt`, `-headers` and
`-winpthreads` 14.0.0-r0), `-Wall -Wextra -Werror`, and no time stamp in
the PE header.

## Reference build

`pipes.exe` (22,016 bytes), SHA-256
`bd3425f035ac504f5a0d3d3009ed84301e0151468e8ac52cf3498823742f1da8`
(`pipes.sha256`), built 2026-12-12 in this repository's Linux container;
a second build with `--no-cache` gave the same bytes and the same
`packages.txt`. It imports only `KERNEL32.dll` and the Universal C
Runtime (`api-ms-win-crt-*`). `cargo xtask` checks the hash before
putting it in the phase 4 image at `/apps/wine/test/pipes.exe`.

Under Wine on Linux (the pinned Wine tree and prefix template, in the
same Alpine image, with Keel's environment for Wine, `xtask/src/wine.rs`
`ENV`, and no network): the nine lines above, exit 0.

## Licences of what the binary contains

- `pipes.c`: this repository's licence (MIT OR Apache-2.0).
- The MinGW-w64 runtime start-up code: `LICENSE-MinGW-w64-runtime.txt`,
  as for `fixtures/hello-crt` (its README gives the file's origin).
