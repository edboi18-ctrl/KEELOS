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
- **The prefix template goes to `/opt/wine-prefix`** (P4-T3): the
  prefix `wineboot --init` made in the Wine build (wine-image run
  47692232983), a second asset of the same release, pinned the same way.
  That run's Wine differs from the pinned tree only in each PE file's
  build timestamp and header checksum, so the prefix is the pinned
  Wine's. It is 272.5 MiB unpacked: `wineboot` copies Wine's PE DLLs into
  `system32`. Its archive is GNU tar's (BusyBox), with 34 paths over 100
  bytes in GNU long-name records, which the tar reader now takes (and
  with that magic it no longer reads bytes 345 on as a name prefix, which
  only POSIX `ustar` archives have).
- **Only the phase 4 test image carries them,** for now. Together they
  make the boot files about 548 MiB, and the phases 0 to 3 boots do not
  need them. A phase 4 entry in `cargo xtask test` boots that image.
- **A test tree that large boots from a disk image.** QEMU's virtual FAT
  drive (`fat:`), which test boots used, has a fixed geometry of 504 MiB
  (QEMU 8.2.2 `block/vvfat.c`, `vvfat_open`); with the 548 MiB tree the
  boot did not start at all (an empty serial log, with 4 or 8 GiB of
  RAM). A tree over 448 MiB is written as the release's disk image
  (`dist::disk_image`: GPT, FAT32) to `target/test-disk.img` instead,
  about 1.1 GiB, and `target/esp` is removed.

## Evidence

- Boot test `wine.prefix` (phase 4): the registry starts with Wine's
  header, `dosdevices/c:` is the link `../drive_c` and leads there, `z:`
  leads to the root, `system32/ntdll.dll` (through `c:`) keeps the mark,
  and a `winsxs` file with a long-name path is there. Without the prefix
  in the image it fails (ENOENT).
- Boot test `wine.image` (phase 4): `/opt/wine/bin/wine` is an ELF file
  with mode 0755, `winecfg` is a symbolic link to `wine` and leads to the
  same file, and `ntdll.dll` keeps the "Wine builtin DLL" mark at 0x40.
  With the links left out of the image it fails (ENOENT).
- Host tests: `wine::tests` (a 216-byte `.tar.xz` made by XZ Utils, in
  `xtask/testdata/`; any one changed byte is refused or reads back the
  same; a stream with no check is refused), `tar::tests` (links and GNU
  long names read; the prefix field POSIX-only; two long names in a row,
  a dangling one, and hard links even with a target, refused),
  `cpio::tests` in `xtask` and
  `keel-core`, `vfs::tests::unpacks_archives`. Each mutation-checked.
- `cargo xtask test --phase 4` takes about 90 s under TCG, build and
  disk image included.

## Not yet covered

- **lzma-rs is lenient** in five places XZ Utils is not: it does not
  check an LZMA2 chunk's compressed size against the bytes used, that
  the range coder's first byte is zero, or that block padding is zero.
  A change there decodes the same data (the test pins exactly which
  bytes), so the contents are still what the CRC64 and the SHA-256 say.
- **The prefix is a second copy of Wine's DLLs.** About 272 MiB of the
  image could be saved by links instead of copies; not tried.
- **Nothing runs Wine yet** (P4-T4 onwards).

## Amended: Wine's own compartment root (2026-12-06)

ADR 0054 moves the tree and the template off the system root: Wine is at
`/apps/wine/opt/wine` and the prefix template at
`/apps/wine-prefix/home/wine/.wine`, the base and prefix of Wine's
compartment, which sees them as `/opt/wine` and `/home/wine/.wine`. The
boot tests `wine.image` and `wine.prefix` check them there.
