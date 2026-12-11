# Wine build and trace (P4-T1, P3-T1)

`Dockerfile` builds a minimal console-only Wine on Alpine (musl) and traces
`wine cmd /c echo hello` with `strace` on a real Linux kernel. The
`wine-image` workflow runs it; locally (Docker):

    docker build --output type=local,dest=out wine/build

## Output

| File | What |
| --- | --- |
| `wine-11.0-musl-x86_64.tar.xz` | The installed tree (`/opt/wine`): `make install-lib` (no headers, import libraries or build tools), debug information stripped |
| `wine-prefix-11.0-musl-x86_64.tar.xz` | The prefix template (P4-T3): `/tmp/prefix` as `wineboot --init` left it, registry written out (`wineserver -w`), before the warm runs |
| `trace.txt` | `strace -f` of `wine cmd /c echo hello`, warm prefix |
| `counts.txt` | `strace -f -c` of the same: calls and errors per system call |
| `prefix-trace.txt` | `strace -f` of `wineboot --init` (creating the prefix) |
| `hello-stdout.txt`, `prefix-stdout.txt` | Their output and exit status |
| `packages.txt` | Every Alpine package installed, with its exact version |
| `kernel.txt` | `uname -srm` of the kernel the trace ran on |
| `SHA256SUMS` | Hashes of all of the above |

## Pins

- Base image: `alpine:3.24.4@sha256:f59abe65...71bf`, the same pin as
  `fixtures/musl-hello`.
- Wine 11.0 (stable, released 2026-01-13),
  `https://dl.winehq.org/wine/source/11.0/wine-11.0.tar.xz`, SHA-256
  `c07a6857933c1fc60dff5448d79f39c92481c1e9db5aa628db9d0358446e0701`.
  When the pin was made (2026-11-22) the upstream detached signature
  `wine-11.0.tar.xz.sign` verified as a good signature from Alexandre
  Julliard's key, fingerprint
  `DA23 579A 74D4 AD9A F9D3 F945 CEFA C8EA AF17 519D`, fetched from
  keyserver.ubuntu.com. The key itself was not independently certified
  (trust on first use, as for Limine in `docs/DEPENDENCIES.md`). The build
  checks the SHA-256.
- Configure flags: each is listed by Wine 11.0's `./configure --help`.
  64-bit only (`--enable-archs=x86_64`, which needs the MinGW-w64
  cross-compiler, `mingw-w64-gcc`), no tests, no Win16, no X11 or Wayland,
  and every optional library off.

## Trimming

Keel's root filesystem is in RAM, so the image is trimmed as the spec's
memory budget asks (section 5): `make install-lib` instead of `make
install`, then `strip --strip-debug` on every ELF and PE file. That
takes the install from 909 MB (wine-image run 46283401328) to about
279 MB (`du`: 272,028 KiB, run 46794916650); the `.tar.xz` is 32 MB. Wine's own install-time strip needs `install --strip-program`,
which Alpine's BusyBox `install` does not have, so the Dockerfile strips
after installing. Stripping keeps the "Wine builtin DLL" mark at offset
0x40 of each PE file; the build checks it on `ntdll.dll`.

## Notes on musl

- Wine's Unix libraries get an `$ORIGIN` rpath. Without it musl's dynamic
  linker cannot resolve their `ntdll.so` dependency and Wine stops with
  `could not load kernel32.dll, status c0000135`; the Dockerfile comment
  cites the musl source. Setting `LD_LIBRARY_PATH` to
  `lib/wine/x86_64-unix` also works; the rpath needs no environment.
- `wineboot --init` reports `failed to start
  L"C:\\windows\\syswow64\\rundll32.exe": c0000135`. Expected: the build
  is 64-bit only, so there are no 32-bit (WoW64) programs to run.

## Fetched first, then built offline (P4-S1)

The `sources` stage fetches the pinned packages and the Wine source and
checks every SHA-256; it is the only stage with a network. Every step
after it runs as `RUN --network=none` and starts with `require-offline`,
which fails the build unless the loopback is the step's only network
interface, so a step that lost `--network=none` fails rather than passing
quietly. The packages and the source are checked again after they are
copied in, apk installs with `--no-network`, and `configure`, `make`, the
strip and the trace all run offline (ADR 0061).

## Package pins

Every package the build adds to the base image, dependencies included
(39 files), is pinned by SHA-256 in `packages.lock`. The build fetches
each by name, then `sha256sum -c` requires every pinned file name (the
name carries the exact version) with its hash, no extra file may be
present, and apk installs from those files alone with the network off,
so a missing dependency also fails. apk still checks Alpine's signature
on each package. Checked by tampering: a changed hash, a changed version
and a removed dependency each fail the build.

Alpine replaces a package in a stable branch when it ships a fix, and
the old file leaves the mirror, so in time the build fails to fetch a
pinned file. That is deliberate: renew the pins on purpose,

    docker build --target pins --output type=local,dest=wine/build wine/build

review the diff of `packages.lock` (which packages changed and why), and
commit it. The lock was made on 2026-11-23 and matches the versions CI's
`wine-image` run 4 installed.

Renewals:
- **2026-11-29:** zstd-libs 1.5.7-r2 to 1.6.0-r1. Alpine replaced it in
  3.24-stable on 2026-11-24 ("main/zstd: security upgrade to 1.6.0"),
  and `wine-image` run 9 failed to fetch the old file. The other 38 pins
  are unchanged.
- **2026-12-06:** xz and xz-libs 5.8.4-r0 to 5.8.5-r0, an upstream
  security release (xz 5.8.5 NEWS, 2026-12-03: a data corruption fix in
  the LZMA2 encoder, GHSA-vhhh-g38j-pr8q); `wine-image` run 47684358482
  failed to fetch the old files and showed the other 37 pins unchanged.
  Renewed by hand, because this environment's containers cannot reach
  Alpine over TLS: the two files from
  `https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/`, hashed, and
  their control-section SHA-1s checked against the `C:` entries of that
  APKINDEX. The build checks every pin and Alpine's package signatures.
