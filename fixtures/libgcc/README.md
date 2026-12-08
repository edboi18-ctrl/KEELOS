# libgcc_s.so.1 for Wine (P4-T6)

Wine's `ntdll.so` names `libgcc_s.so.1` as a needed library (`readelf -d`
of the pinned Wine tree, `xtask/src/wine.rs`), so `wine` itself cannot
start without it. `wineserver` does not need it. Wine was built with
Alpine 3.24's GCC, so this is Alpine's own copy, the one the Wine build
links against. On Keel it is in Wine's compartment root at
`/usr/lib/libgcc_s.so.1`, where Alpine installs it and on musl's default
library path (ADR 0056).

## Where it comes from

- **The package:** `libgcc-15.2.0-r5.apk` from
  `https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/`, downloaded
  2026-12-06. Its SHA-256,
  `393dcd32629f06d7d85409c272d142d0c082772d10b87ef55ee82f47de3be637`, is
  the one the Wine build pins in `wine/build/packages.lock`, and its
  control section's SHA-1 matches the `C:` entry
  (`Q1N5wVbFPgzBQOh8ecCj3SK27lFVI=`) of that mirror's APKINDEX. apk
  checks Alpine's signature on it when the Wine build installs it.
- **The file:** the package's one file, `usr/lib/libgcc_s.so.1`, unpacked
  with `tar -xzif` (an apk is three gzip streams: signature, control,
  data). Its SHA-256 is in `libgcc_s.sha256`, which `xtask` checks on
  every build. It reports `GCC: (Alpine 15.2.0) 15.2.0`, has the soname
  `libgcc_s.so.1`, and needs only `libc.musl-x86_64.so.1`.

To check it again: download the apk above, check its SHA-256 against
`wine/build/packages.lock`, unpack it, and compare
`usr/lib/libgcc_s.so.1` with `libgcc_s.sha256`.

## Licence and source

- **Licence:** GCC's runtime library: GPL-3.0-or-later with the GCC
  Runtime Library Exception 3.1. Both texts are here, from GCC's
  `releases/gcc-15.2.0` tag: `LICENSE-GPL-3.0.txt` (`COPYING3`) and
  `LICENSE-GCC-RUNTIME-EXCEPTION-3.1.txt` (`COPYING.RUNTIME`). Alpine's
  package metadata says `GPL-2.0-or-later AND LGPL-2.1-or-later`, for the
  whole `gcc` origin package.
- **Corresponding source** (GPL-3.0 section 6(d): source on another
  server, with these directions next to the object code). This binary
  was built by Alpine from:
  - GCC 15.2.0, `https://gcc.gnu.org/pub/gcc/releases/gcc-15.2.0/gcc-15.2.0.tar.xz`
    (also on `https://ftp.gnu.org/gnu/gcc/gcc-15.2.0/`), SHA-512
    `89047a2e07bd9da265b507b516ed3635adb17491c7f4f67cf090f0bd5b3fc7f2ee6e4cc4008beef7ca884b6b71dffe2bb652b21f01a702e17b468cca2d10b2de`,
    as Alpine's build recipe records it;
  - Alpine's build recipe and patches: `main/gcc` of the `3.24-stable`
    branch of Alpine's aports
    (`https://gitlab.alpinelinux.org/alpine/aports/-/tree/3.24-stable/main/gcc`,
    mirrored at `https://github.com/alpinelinux/aports`), `pkgver=15.2.0`,
    `pkgrel=5`, read 2026-12-06.
