# ADR 0060: the Wine performance baseline (`cargo xtask perf`)

Status: accepted (owner, 2026-12-10: "Go ahead with P4-T10"; Phase 4,
P4-T10). Builds on ADR 0056 to 0059 (Wine on Keel) and ADR 0047, amended
(diagnostics timed by the TSC).

## Context

- **P4-T10:** "Performance baseline: time to `echo hello` from a warm
  prefix on Linux versus Keel under the same QEMU settings. Record in
  `docs/perf.md`."
- **A fair comparison needs the same inputs:** the same Wine tree, prefix
  (with the changes Keel's image makes to it) and environment, the same
  virtual machine, and the same measure (keel-launch waits for every Wine
  process, wineserver included).

## Decision

- **`cargo xtask perf [--kvm | --accel NAME]`** (`xtask/src/perf.rs`)
  boots twice with xtask's test-boot QEMU options (`qemu::base_command`)
  and prints both sets of times.
- **Keel:** a `perf` scenario of phase 4 (kernel `Scenario::Perf`,
  `phase4_perf`) runs `/apps/wine-hello.toml` three times through
  keel-launch and prints each run's time until keel-launch has ended (every
  Wine process ended, root removed), with the slow-call diagnostics off.
  It is not one of phase 4's scenarios, so `cargo xtask test` does not run
  it. `wine_run` and `phase4_perf` share `launch`.
- **Linux:** Alpine 3.24's netboot kernel (`vmlinuz-virt`, 6.18.60-0,
  pinned by SHA-256, cached in `target/keel-cache/alpine-3.24-netboot`),
  booted directly (`-kernel`, `-initrd`; new `BootDisk::Kernel`) with an
  uncompressed initramfs:
  - Wine's compartment from the phase 4 image laid at the root
    (`build::wine_compartment` and the new `cpio::Archive::graft`, which
    keeps modes and links), so the files are the very ones Keel runs;
  - the BusyBox fixture at `/bin/busybox`;
  - an `/init` that sets `wine::ENV` exactly (its `PATH` is
    `/opt/wine/bin` alone, so `/init` calls BusyBox's tools by path),
    copies the prefix template afresh before each run (not timed), and
    times `wine cmd /c echo hello` until it returns and until
    `wineserver -w` returns.
- **The results go in `docs/perf.md`,** with the method and what they do
  not show.

## Evidence

- `cargo xtask perf` (TCG, 2026-12-10): Keel median 13,543 ms (13,543,
  13,490, 14,143), Linux 13,239 ms (13,239, 13,799, 13,210); `wine` itself
  returned on Linux after about 9.9 s. About 3 s of each is wineserver's
  default wait after its last client (Wine 11.0 `server/main.c` line 47).
- Boot test `perf.wine_hello` (in the `perf` boot): every run exits 0.
- Host tests: `perf::tests` (reading the `perf:` lines, the median, the
  exported environment) and
  `cpio::tests::graft_moves_a_subtree_with_modes_and_links`.
- Mutations: the time parser reading from the field name instead of after
  it fails its test; `graft` dropping explicit modes fails its test (at
  first it did not: the test file was ELF, which gets 0755 anyway; it is
  now a script with mode 0750).
- Found on the way: the first Linux run printed empty times, because
  `wine::ENV`'s `PATH` hid BusyBox's tools from `/init`; and BusyBox's
  fixture is checked in without its execute bit (the Linux kernel refused
  `/init` with `EACCES`), so the initramfs sets 0755 itself.

## Not yet covered

- **KVM:** not measured here (no KVM in this container).
- **Profiles:** where the time goes, on either system.
