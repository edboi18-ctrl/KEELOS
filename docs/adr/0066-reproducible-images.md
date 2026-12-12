# ADR 0066: reproducible images, checked by two CI jobs

Status: accepted (Phase 4, P4-S6; SR-30).

## Context

- **SR-30:** "Two clean builds from the same commit produce
  byte-identical kernel and initramfs. The hashes are recorded in
  `docs/STATUS.md`."
- **Spec section 7:** "SR-30 is judged between two independent CI
  jobs. A kernel built on the user's Windows PC matching the CI kernel
  byte for byte is a stretch goal."
- **Already in place:** the kernel and user programs are built with
  `--remap-path-prefix` for the workspace, Cargo's home and rustup's
  home (`build::target_flags`); the cpio writer sets every modification
  time to 0; `cargo xtask dist` uses no timestamps and derives every
  identifier from the contents. Nothing checked that a second build
  gives the same bytes.

## Decision

- **`cargo xtask repro`** (`xtask/src/repro.rs`): two clean release
  builds (`BootMode::Normal`, the tree `dist` ships), one after the
  other in `target/repro`, the directory removed before each. The four
  files of the boot volume are compared byte for byte: `BOOTX64.EFI`
  (with the configuration's checksum enrolled), `limine.conf`, the
  kernel and the initramfs. It prints their SHA-256; a difference names
  each file and its first differing byte, and keeps both trees
  (`target/repro-a`, `target/repro-b`).
- **`--once FILE` and `--compare A B`** split the same check across two
  machines: one clean build's hashes, in `sha256sum`'s format, and a
  comparison that needs a line for each of the four files, in order, so
  an empty or cut file never passes.
- **Builds go where `build::set_build_dir` says:** the kernel, system
  programs and test programs, each in its usual place below it
  (`target/` by default, as before).
- **The same directory both times:** the build directory's path is in
  the binaries (panic locations, remapped to `/keel/target/...`), and
  two CI jobs build at the same path. Builds at different paths, or on
  different hosts, matching is the stretch goal, not this check.
- **CI (`ci.yml`), on every push:** jobs `repro (a)` and `repro (b)`
  each run `cargo xtask repro --once` on their own runner and upload the
  file; `repro-compare` downloads both and runs `cargo xtask repro
  --compare`. The actions are the ones `release.yml` already pins by
  commit SHA (upload-artifact v7.0.2, download-artifact v8.0.2), with
  only the inputs it already uses. This changes `.github/workflows/`, so
  under SR-36 its pull request names the change and only the owner
  merges it.

## Evidence

- `cargo xtask repro` (2026-12-12): the two clean builds are
  byte-identical, each having compiled the kernel and `keel-core` from
  nothing. Two separate `--once` builds compare as identical, with the
  same hashes. No source change was needed.
- Mutations:
  - the build's time written into the initramfs: `repro` fails, naming
    `boot/initramfs.cpio` (first difference at byte 79,300), and also
    `limine.conf` (which records the initramfs's hash) and
    `BOOTX64.EFI` (which carries the configuration's);
  - a hash file with one digit changed: `--compare` fails, naming
    `boot/keel-kernel`.
- Host tests: first differences, differing trees, and hash files
  (equal, differing, empty, cut, reordered, malformed).

## Consequences

- Every push now builds the release tree twice more, on two runners
  (about a minute each), in parallel with the other jobs.
- The hashes in `docs/STATUS.md` are of one commit; each CI run prints
  its own commit's.
