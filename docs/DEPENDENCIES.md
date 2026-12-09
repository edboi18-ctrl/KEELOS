# Dependencies

Every third-party input to the build: version, license, how it is pinned
and verified, and why it is here (SR-29, SR-32). Nothing enters the build
without a row in this file.

## Toolchain

| Input | Version | Pinned by | Verified by |
| --- | --- | --- | --- |
| Rust | 1.100.0 (stable), target `x86_64-unknown-none` | `rust-toolchain.toml` | rustup checks each component against the hashes in the signed channel manifest |

## Bootloader

| Input | Version | License | Pinned by | Verified by |
| --- | --- | --- | --- | --- |
| Limine `limine-binary.tar.gz` (uses `BOOTX64.EFI`, `LICENSE`) | 12.9.6 | BSD-2-Clause | URL and SHA-256 in `xtask/src/limine.rs` | SHA-256 of the archive and of each extracted file on every build |

Pin record for Limine 12.9.6, made 2026-11-17:

- Archive SHA-256:
  `b38aabb042b0c0f9f562b7741be3c1204838d7bbacfa78bb411c674bd5b984ee`
- `BOOTX64.EFI` SHA-256:
  `e486ae7abd7d5b88f98f43cfd6e8f9057ff975ecd667dfb33f1581de36e00982`.
  This is the file as downloaded. The copy shipped in an image differs
  in 128 bytes only: `xtask` enrols the BLAKE2B of that image's
  `limine.conf` after the `++CONFIG_B2SUM_SIGNATURE++` marker (ADR 0010).
  When moving to a new Limine release, check that its `BOOTX64.EFI` still
  has exactly one marker followed by 128 `0` digits; `enroll_config`
  refuses it otherwise.
- The upstream detached signature `limine-binary.tar.gz.sig` verified as a
  good signature from the Limine release key
  `05D2 9860 D0A0 668A AEFB 9D69 1F3C 021B ECA2 3821` (Mintsuki), fetched
  from keyserver.ubuntu.com. The key itself was not independently
  certified (trust on first use); the fingerprint matches the one that
  upstream's release workflow publishes in its release notes.
- 12.9.6 (2026-10-28) was chosen over 12.10.0 because the latter was
  three days old when the pin was made.

To move to a new Limine release: download the archive and its `.sig`,
verify the signature against the fingerprint above, then update the
version, URL, and the three SHA-256 values in `xtask/src/limine.rs` and
this section.

## Crates

All crates are vendored in `vendor/` and resolved from there
(`.cargo/config.toml`); `Cargo.lock` is committed. Cargo verifies every
vendored file against the crate's `.cargo-checksum.json`.

Kernel (linked into the image):

| Crate | Version | License | Why |
| --- | --- | --- | --- |
| `spin` | 0.12.3 | MIT | Spinlock for the console sinks |
| `font8x8` | 0.3.1 | MIT (font data is public domain) | 8x8 bitmap font for the framebuffer console |

Host tool `xtask` only (never linked into the image):

| Crate | Version | License | Why |
| --- | --- | --- | --- |
| `sha2` | 0.11.1 | MIT OR Apache-2.0 | SHA-256 of downloads and release artifacts |
| `blake2` | 0.11.0 | MIT OR Apache-2.0 | BLAKE2B hashes written into `limine.conf` (SR-27) |
| `fatfs` | 0.3.6 | MIT | Writes the FAT32 system partition of the release disk image (built without the `chrono` feature, so no timestamps) |
| `lzma-rs` | 0.3.0 | MIT | Decodes the built Wine (`.tar.xz`, ADR 0053); no unsafe code |
| `crc` 3.4.0, `crc-catalog` 2.5.0 | see `Cargo.lock` | MIT OR Apache-2.0 | Dependencies of `lzma-rs` (its xz checks) |
| `bitflags` 1.3.2, `byteorder` 1.5.0, `log` 0.4.35 | see `Cargo.lock` | MIT OR Apache-2.0; Unlicense OR MIT (`byteorder`) | Dependencies of `fatfs` |
| `digest`, `crypto-common`, `block-buffer`, `hybrid-array`, `typenum`, `const-oid`, `cpufeatures`, `cmov`, `ctutils`, `cfg-if`, `libc` | see `Cargo.lock` | MIT OR Apache-2.0 | Transitive dependencies of the two RustCrypto crates above (`libc` only on non-x86 hosts) |

## Wine (Phase 3 trace, Phase 4 build input)

Built by `wine/build/Dockerfile` (the `wine-image` workflow); see
`wine/build/README.md`. The built tree is a release asset the owner
uploads, pinned below and fetched by `cargo xtask fetch-wine`
(`xtask/src/wine.rs`). It is in the phase 4 test image, at `/apps/wine/opt/wine`
(ADR 0053).

| Input | Version | License | Pin |
| --- | --- | --- | --- |
| Wine source | 11.0 (stable, 2026-01-13) | LGPL-2.1-or-later | `https://dl.winehq.org/wine/source/11.0/wine-11.0.tar.xz`, SHA-256 `c07a6857933c1fc60dff5448d79f39c92481c1e9db5aa628db9d0358446e0701`, checked by the build. Upstream signature verified 2026-11-22 against key `DA23 579A 74D4 AD9A F9D3 F945 CEFA C8EA AF17 519D` (Alexandre Julliard), fetched from keyserver.ubuntu.com: trust on first use. |
| Built Wine | 11.0, musl, x86-64 (`make install-lib`, debug information stripped) | LGPL-2.1-or-later | `wine-11.0-musl-x86_64.tar.xz` of the release `wine-11.0-keel1` (`https://github.com/edboi18-ctrl/KEELOS/releases/download/wine-11.0-keel1/wine-11.0-musl-x86_64.tar.xz`), 32,441,964 bytes, SHA-256 `1f72b28f89061332d25a24468838fe118be1d1eda6e3f234e0fc2d68879224c2`: the output of wine-image run 46794916650 (its `SHA256SUMS` lists the same hash), uploaded by the owner on 2026-12-06. Checked by `xtask` on every fetch. |
| `libgcc_s.so.1` for Wine | GCC 15.2.0, Alpine `libgcc-15.2.0-r5` | GPL-3.0-or-later WITH GCC-exception-3.1 (texts in `fixtures/libgcc/`) | `fixtures/libgcc/libgcc_s.so.1`, SHA-256 `5ea51dd885b6fc691eccc569d0bda739204204f6161e97075b26dc9c050d1ca1` in `libgcc_s.sha256`, checked by `xtask` on every build; unpacked from the apk the Wine build pins (`wine/build/packages.lock`). Provenance and the corresponding source's location in `fixtures/libgcc/README.md`. In the phase 4 image at `/apps/wine/usr/lib/libgcc_s.so.1` (ADR 0056). |
| `hello-crt.exe` (test program) | MinGW-w64 14.0.0 runtime and GCC 15.2.0 `libgcc`, statically linked (Alpine `mingw-w64-*` packages pinned in `wine/build/packages.lock`) | MinGW-w64 runtime notices (ZPL-2.1 and others, `fixtures/hello-crt/LICENSE-MinGW-w64-runtime.txt`); libgcc under GPL-3.0-or-later WITH GCC-exception-3.1; `hello-crt.c` MIT OR Apache-2.0 | `fixtures/hello-crt/hello-crt.exe`, SHA-256 `2b8c76a60bd4db85c1e2a147c3236345d33df0aa4f0853ecca12959de55e1cb0` in `hello-crt.sha256`, checked by `xtask`; built by the fixture's Dockerfile, reproducible. In the phase 4 test image only, at `/apps/wine/test/hello-crt.exe` (ADR 0057). |
| `seh.exe` (test program) | MinGW-w64 14.0.0 runtime and winpthreads, GCC 15.2.0 `libstdc++` and `libgcc`, statically linked (Alpine `mingw-w64-*` packages pinned in `wine/build/packages.lock`); compiled by Alpine `clang22` 22.1.3-r2 and `lld22` 22.1.3-r0 | MinGW-w64 runtime notices (`fixtures/seh/LICENSE-MinGW-w64-runtime.txt`), winpthreads MIT and BSD-style (`LICENSE-winpthreads.txt`); libstdc++ and libgcc under GPL-3.0-or-later WITH GCC-exception-3.1; `seh.cpp` MIT OR Apache-2.0 | `fixtures/seh/seh.exe`, SHA-256 in `seh.sha256`, checked by `xtask`; built by the fixture's Dockerfile, reproducible. In the phase 4 test image only, at `/apps/wine/test/seh.exe` (ADR 0059). |
| Wine prefix template | made by `wineboot --init` with that Wine (11.0) | LGPL-2.1-or-later (Wine's own files) | `wine-prefix-11.0-musl-x86_64.tar.xz` of the same release, 32,331,540 bytes, SHA-256 `8a56f9e261e19abda31d781ff8f9aad7a4f2354e1900b6ae360229d9ea95e1dc`: the output of wine-image run 47692232983 (its `SHA256SUMS` lists the same hash), uploaded by the owner on 2026-12-06. Checked by `xtask` on every fetch. In the phase 4 image at `/apps/wine-prefix/home/wine/.wine` (ADRs 0053, 0054). |
| Base image | `alpine:3.24.4` | MIT and others (Alpine) | digest `sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf` |
| Build packages | Alpine 3.24: `build-base`, `mingw-w64-gcc` 15.2.0, `flex`, `bison`, `linux-headers`, `perl`, `xz`, `strace` 6.19 and their dependencies, 39 files | various (each package's license is in `packages.txt` in the output) | every file by SHA-256 in `wine/build/packages.lock`, checked before install; renewal procedure in `wine/build/README.md` |

## Host tools (not build inputs)

These run on the developer's machine or the CI runner. They do not
contribute bytes to the image, so they are named here but not hash-pinned.

| Tool | Used for |
| --- | --- |
| `curl`, `tar` | Downloading and unpacking the Limine archive, and downloading the built Wine (ADR 0001); the results are SHA-256 verified |
| QEMU (`qemu-system-x86_64`) and OVMF/edk2 firmware | `cargo xtask run`, `test`, `boot-check`. CI installs the runner distribution's packages (`qemu-system-x86`, `ovmf` on Ubuntu 24.04). |
| `cargo-deny` 0.21.0 (MIT OR Apache-2.0) | `cargo xtask audit` advisory check. Upstream release binary, pinned by SHA-256 in `xtask/src/audit.rs` and verified on every run: Linux `a2170b85...b4585a903`, Windows `8c445ef9...bfcef4824`; both equal the `.sha256` files upstream publishes beside the assets (checked 2026-11-17). It downloads the RustSec advisory database at run time, which is by nature unpinned. |
| GitHub CLI (`gh`) | `cargo xtask verify` (attestation check) on the owner's PC; `gh release create` in the release workflow (preinstalled on hosted runners) |
| `git` | `cargo xtask dist` clean-tree check |

## GitHub Actions

Every action is first-party (owned by GitHub) and pinned by full commit
SHA (SR-32). The SHAs were read from the upstream tags with
`git ls-remote --tags` on 2026-11-17. No third-party action is used; the
release is created with the `gh` CLI in a plain shell step.

| Action | Version | Commit SHA | Used in |
| --- | --- | --- | --- |
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` | `ci.yml`, `release.yml`, `wine-image.yml` |
| `actions/upload-artifact` | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | `release.yml`, `wine-image.yml` |
| `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | `release.yml` |
| `actions/attest-build-provenance` | v4.2.2 | `4d101475d8b20a2381f78447822ac1eab6504dd8` | `release.yml` |

Runner image: `ubuntu-24.04` (GitHub-hosted). Its preinstalled `rustup`
installs the toolchain named in `rust-toolchain.toml`.
