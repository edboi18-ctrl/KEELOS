# Performance baselines

## Wine: `wine cmd /c echo hello` (P4-T10)

The spec's Phase 4 baseline: "time to `echo hello` from a warm prefix on
Linux versus Keel under the same QEMU settings." Measured with
`cargo xtask perf` (ADR 0060), which anyone can rerun.

### Method

- **Same QEMU settings:** both boots use xtask's test-boot command line
  (`qemu::base_command`): `-machine q35 -m 4G -smp 1`, the same firmware
  (OVMF), and the same CPU model and accelerator. Under TCG that is
  `-cpu max,smap=off`, as for phase 4 (ADR 0056). One CPU each.
- **Same Wine, prefix and environment:** the Linux guest's root is Wine's
  compartment as the phase 4 image carries it (`build::wine_compartment`):
  the pinned Wine 11.0 tree, musl's loader, `libgcc_s.so.1`, and the prefix
  template with Keel's changes (update stamp `disable`, network services
  off, ADR 0056). The environment is `wine::ENV`, the same seven entries.
- **Warm prefix:** the prefix already exists (made by `wineboot --init` in
  the Wine build) and is never updated, and wineserver is not running
  before a run. Each run starts from the template:
  - on Keel, keel-launch lays a fresh ephemeral root over it;
  - on Linux, `/init` copies it to `/home/wine/.wine` first (not timed).
- **What is timed:** from starting `wine cmd /c echo hello` until every
  Wine process has ended, wineserver last:
  - on Keel, keel-launch's whole run (`perf` scenario of phase 4), which
    also makes and removes the ephemeral root and reads the manifest;
  - on Linux, until `wineserver -w` returns; the time when `wine` itself
    returned is also recorded.
  - Wineserver waits 3 s after its last client before it exits (Wine
    11.0 `server/main.c` line 47, `process.c` lines 615-616), so about 3 s
    of each total is that wait, on both systems.
- **Clocks:** Keel's monotonic clock (TSC or HPET); Linux's
  `/proc/uptime` (10 ms steps).
- **The Linux kernel:** Alpine 3.24's netboot `vmlinuz-virt`, Linux
  6.18.60-0-virt, pinned by SHA-256 in `xtask/src/perf.rs`.

### Results

2026-12-10, this repository's Linux container: QEMU 8.2.2 with TCG (no
KVM there), commit after `03cfb48` with P4-T10's changes.

| Run | Keel | Linux: every process ended | Linux: `wine` returned |
|---|---|---|---|
| 1 | 13,543 ms | 13,239 ms | 9,879 ms |
| 2 | 13,490 ms | 13,799 ms | 10,490 ms |
| 3 | 14,143 ms | 13,210 ms | 9,900 ms |
| **Median** | **13,543 ms** | **13,239 ms** | **9,900 ms** |

- **Keel is within about 2% of Linux** (median 13.54 s against 13.24 s),
  less than the spread between runs on either system (about 4-5%).
  Keel's figure also includes keel-launch's own work (the manifest and
  the ephemeral root), which the Linux figure leaves out.
- **The earlier run of the same command** in the same session gave Keel
  13,448, 13,315 and 13,803 ms (its Linux half did not record times).

### What this does not show

- **Hardware acceleration.** These are TCG figures, where QEMU emulates
  every instruction. Under KVM the comparison may change: Keel's clock reads
  the HPET when the TSC is not invariant, and each HPET read leaves the
  virtual machine (ADR 0047, amended 2026-12-07). Linux chooses its
  own clocksource; which one, and what it costs, was not measured.
  `cargo xtask perf --kvm` measures the comparison on a machine with KVM;
  not yet run.
- **Where the time goes** inside Wine on each system: the totals only.
- **Repeated runs with a running wineserver** (a "hot" server): every run
  here starts it.
- **Variance:** three runs each; the figures above are for comparing the
  two systems under the same conditions, not absolute speeds.
