# ADR 0053: the built Wine in the phase 4 image

Status: accepted (owner, 2026-12-06: "Yes to both", to the prefix
template and to a vendored xz decoder; Phase 4, P4-T3). Builds on ADR
0052 (the boot image is outside the tmpfs caps) and ADR 0001 (fetching
pinned inputs).

## Context

- **Wine is a release asset.** The owner's decision (2026-12-02) is that
  the built tree is attached to a release of this repository and pinned
  by SHA-256; `cargo xtask fetch-wine` fetches it (`xtask/src/wine.rs`,
  release `wine-11.0-keel1`).
- **It is a `.tar.xz` with symbolic links.** 892 files, 19 directories
  and 12 symbolic links (`wine/bin/winecfg -> wine` and the other
  program names), 264.4 MiB unpacked. `xtask` read only plain tar
  archives of files and directories, and neither the initramfs writer
  nor the kernel's unpacker made symbolic links.
- **Host tools are not enough.** Windows' `tar` can unpack `.tar.xz`, but
  making symbolic links on Windows needs a privilege or developer mode,
  and the owner builds on Windows.

## Decision

- **xz is decoded in Rust.** `lzma-rs` 0.3.0 (MIT; `#![forbid(unsafe_code)]`)
  is vendored with its dependency `crc` 3.4.0 (`crc-catalog` 2.5.0), each
  checked against the crates.io index checksum. It decodes the pinned
  archive to the same bytes as XZ Utils (SHA-256 `3747b9bd...c2af` of the
  264.4 MiB tar). Its decoder also accepts an xz stream with no check at
  all, so `wine::unpack` requires the stream's Check type to be CRC64
  (The .xz File Format 1.2.1, section 2.1.1.2), which the decoder then
  verifies per block. The archive is pinned by SHA-256 before any of this.
- **The tar reader takes symbolic links** (typeflag `2`, target in the
  linkname field), kept as written. Hard links, devices, GNU long names
  and pax headers are still refused.
- **The image carries symbolic links.** `xtask`'s cpio writer writes
  them (`S_IFLNK | 0777`, the target as the member's data, as Linux's
  `init/initramfs.c` `do_symlink` reads it), the kernel's cpio reader
  recognises them, and `Fs::unpack` makes them with
  `create_symlink_as`. A target is resolved at lookup time like any
  other symbolic link, inside the root of the lookup, so a target such as
  `/` cannot leave a compartment's tree.
- **Wine goes to `/opt/wine`,** the `--prefix` it was configured with, so
  it finds itself where it was built for. Every member must be under
  `wine/`.
- **Only the phase 4 test image carries it,** for now. It makes the
  initramfs about 280 MB, and the phases 0 to 3 boots do not need it.
  A phase 4 entry in `cargo xtask test` boots that image.

## Evidence

- Boot test `wine.image` (phase 4): `/opt/wine/bin/wine` is an ELF file
  with mode 0755, `winecfg` is a symbolic link to `wine` and leads to the
  same file, and `ntdll.dll` keeps the "Wine builtin DLL" mark at 0x40.
  With the links left out of the image it fails (ENOENT).
- Host tests: `wine::tests` (a 216-byte `.tar.xz` made by XZ Utils, in
  `xtask/testdata/`; any one changed byte is refused or reads back the
  same; a stream with no check is refused), `tar::tests` (links read;
  hard links refused even with a target), `cpio::tests` in `xtask` and
  `keel-core`, `vfs::tests::unpacks_archives`. Each mutation-checked.
- `cargo xtask test --phase 4` takes about 80 s under TCG, build
  included.

## Not yet covered

- **lzma-rs is lenient** in five places XZ Utils is not: it does not
  check an LZMA2 chunk's compressed size against the bytes used, that
  the range coder's first byte is zero, or that block padding is zero.
  A change there decodes the same data (the test pins exactly which
  bytes), so the contents are still what the CRC64 and the SHA-256 say.
- **The prefix template** (`wine-prefix-11.0-musl-x86_64.tar.xz`, made by
  the Wine build from fa20e02 on) is not in the image yet: it is added
  once the owner uploads it and it is pinned.
- **Nothing runs Wine yet** (P4-T4 onwards).
