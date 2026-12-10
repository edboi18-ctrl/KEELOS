//! P4-T10: the performance baseline (spec section 9, Phase 4: "time to
//! `echo hello` from a warm prefix on Linux versus Keel under the same QEMU
//! settings"; ADR 0060, docs/perf.md).
//!
//! `cargo xtask perf [--kvm | --accel NAME]` boots twice with the options
//! test boots use (`qemu::base_command`: q35, 4 GiB, one CPU, the same CPU
//! model and accelerator, `smap=off` under TCG as for phase 4):
//!
//! - **Keel:** the phase 4 image's `perf` scenario runs
//!   `wine cmd /c echo hello` through keel-launch three times and prints,
//!   for each, the time from keel-launch's start until every Wine process,
//!   wineserver last, has ended and the ephemeral root is removed.
//! - **Linux:** Alpine 3.24's netboot kernel (pinned by SHA-256) with an
//!   initramfs whose root is Wine's compartment exactly as the phase 4 image
//!   carries it (`build::wine_compartment`: the same Wine tree, musl,
//!   libgcc and prefix template, with the same changes), BusyBox (the
//!   fixture) and an `/init` that runs the same command three times with
//!   the same environment (`wine::ENV`). Before each run the prefix template
//!   is copied afresh (not timed), as Keel's ephemeral root starts from the
//!   template; each run is timed until `wine` returns and until
//!   `wineserver -w` returns, that is until the server, the last Wine
//!   process, has ended, the like of what keel-launch waits for.
//!
//! "Warm prefix": the prefix already exists (made by `wineboot --init` in
//! the Wine build, ADR 0053) and is not updated (its `.update-timestamp`
//! says `disable`, ADR 0056), so no run creates or updates it; wineserver
//! is not running before a run, on either system.

use std::time::Duration;

use crate::util::{self, Result};
use crate::{build, cpio, fetch, qemu};

/// Alpine 3.24's netboot kernel, `linux-virt` 6.18.60-0 (its bzImage
/// header: "6.18.60-0-virt (buildozer@build-3-24-x86_64) #1-Alpine SMP
/// PREEMPT_DYNAMIC 2026-11-01"). Alpine replaces the file when it updates
/// the kernel; the download then fails until this pin is renewed.
const LINUX_KERNEL_URL: &str =
    "https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/netboot/vmlinuz-virt";
const LINUX_KERNEL_SHA256: &str =
    "1e8ac7aebfab3f0fcb443eae94ad320efbbda51be91b928c32ca1740b44ebe9d";
const LINUX_KERNEL_CACHE: &str = "alpine-3.24-netboot";

/// Runs on each system.
const RUNS: u32 = 3;

/// The Linux guest's `/init`: BusyBox's shell. The environment is Keel's
/// for Wine (`wine::ENV`), set from `exports`.
fn init_script(exports: &str) -> String {
    format!(
        r#"#!/bin/busybox sh
# cargo xtask perf: the Linux half (xtask/src/perf.rs, ADR 0060).
/bin/busybox --install -s /bin
/bin/mount -t proc proc /proc
/bin/mount -t sysfs sys /sys
/bin/mount -t devtmpfs dev /dev
/bin/mount -t tmpfs tmp /tmp
# Keel's environment for Wine, exactly; its PATH is /opt/wine/bin alone,
# so BusyBox's tools are called by their paths below.
{exports}
# The template, as Keel's ephemeral root lays it under each run.
/bin/mv /home/wine/.wine /home/wine/template
now() {{ /bin/cut -d' ' -f1 /proc/uptime; }}
ms() {{ /bin/awk "BEGIN {{ printf \"%d\", ($2 - $1) * 1000 }}"; }}
echo "perf: linux $(/bin/uname -r)"
i=1
while [ $i -le {RUNS} ]; do
  /bin/rm -rf /home/wine/.wine /tmp/.wine-0
  /bin/cp -a /home/wine/template /home/wine/.wine
  t0=$(now)
  wine cmd /c echo hello
  status=$?
  t1=$(now)
  wineserver -w
  t2=$(now)
  echo "perf: linux run $i: wine returned $(ms $t0 $t1) ms, every Wine process ended $(ms $t0 $t2) ms, status $status"
  i=$((i + 1))
done
/bin/poweroff -f
"#
    )
}

/// `export NAME='value'` lines for `wine::ENV`. The values have no single
/// quote (a unit test checks), so single quotes keep them literal.
fn exports() -> Result<String> {
    let mut out = String::new();
    for entry in crate::wine::ENV {
        let (name, value) = entry
            .split_once('=')
            .ok_or_else(|| format!("wine::ENV entry {entry:?} has no '='"))?;
        if value.contains('\'') {
            return Err(format!("wine::ENV value for {name} has a single quote").into());
        }
        out.push_str(&format!("export {name}='{value}'\n"));
    }
    Ok(out)
}

/// The Linux guest's initramfs: Wine's compartment from the phase 4 image
/// at the root, BusyBox, and `/init`.
fn linux_initramfs() -> Result<Vec<u8>> {
    let wine = build::wine_compartment()?;
    let mut archive = cpio::Archive::default();
    archive.graft(&wine, "apps/wine", "");
    archive.graft(&wine, "apps/wine-prefix", "");
    // BusyBox is configured to live at /bin/busybox (fixtures/busybox).
    archive.add_file_mode("bin/busybox", build::busybox()?, 0o755);
    archive.add_file_mode("init", init_script(&exports()?).into_bytes(), 0o755);
    for dir in ["proc", "sys", "dev", "tmp"] {
        archive.add_dir(dir);
    }
    archive.to_bytes()
}

/// The milliseconds on `perf:` lines that start with `prefix`, after
/// `field` (e.g. "every Wine process ended "), in order.
fn times(lines: &[String], prefix: &str, field: &str) -> Vec<u64> {
    lines
        .iter()
        .filter(|l| l.starts_with(prefix))
        .filter_map(|l| {
            let after = &l[l.find(field)? + field.len()..];
            after.split(' ').next()?.parse().ok()
        })
        .collect()
}

/// The median of `values` (the middle one; the lower middle for an even
/// count), or 0 for none.
fn median(values: &[u64]) -> u64 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted
        .get(sorted.len().saturating_sub(1) / 2)
        .copied()
        .unwrap_or(0)
}

pub fn perf(options: &qemu::RunOptions) -> Result<()> {
    // Keel.
    let phase = qemu::phase(4)?;
    let tcg = qemu::RunOptions {
        tcg_without_smap: true,
        ..options.clone()
    };
    qemu::test_boot(phase, Some("perf"), &tcg, Duration::from_secs(1800))?;
    let log = util::workspace_root()
        .join("target")
        .join("test-logs")
        .join("phase4-perf.log");
    let keel_lines: Vec<String> = String::from_utf8_lossy(&util::read(&log)?)
        .lines()
        .map(str::to_string)
        .collect();
    let keel = times(&keel_lines, "perf: keel run", "every Wine process ended ");

    // Linux.
    println!("xtask: ---- Linux guest ----");
    let kernel = fetch::cache_dir(LINUX_KERNEL_CACHE).join("vmlinuz-virt");
    fetch::download(LINUX_KERNEL_URL, LINUX_KERNEL_SHA256, &kernel)?;
    let initrd = util::workspace_root()
        .join("target")
        .join("perf")
        .join("linux-initramfs.cpio");
    util::write(&initrd, &linux_initramfs()?)?;
    let lines = qemu::boot_linux(
        &kernel,
        &initrd,
        "console=ttyS0 quiet panic=-1",
        &tcg,
        Duration::from_secs(1800),
    )?;
    for line in lines.iter().filter(|l| l.starts_with("perf:")) {
        println!("  {line}");
    }
    let linux_ended = times(&lines, "perf: linux run", "every Wine process ended ");
    let linux_returned = times(&lines, "perf: linux run", "wine returned ");
    let ok = |l: &String| l.ends_with("status 0");
    let linux_ok = lines
        .iter()
        .filter(|l| l.starts_with("perf: linux run"))
        .all(ok);

    let expected = RUNS as usize;
    if keel.len() != expected || linux_ended.len() != expected || !linux_ok {
        return Err(format!(
            "expected {expected} timed runs on each with status 0: Keel {keel:?}, Linux {linux_ended:?}"
        )
        .into());
    }
    println!(
        "xtask: wine cmd /c echo hello, {expected} runs each, until every Wine process ended:"
    );
    println!("  Keel:  {keel:?} ms, median {} ms", median(&keel));
    println!(
        "  Linux: {linux_ended:?} ms, median {} ms (wine itself returned after {linux_returned:?} ms)",
        median(&linux_ended)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_reads_each_runs_milliseconds() {
        let lines: Vec<String> = [
            "perf: linux 6.18.60-0-virt",
            "perf: linux run 1: wine returned 11320 ms, every Wine process ended 14620 ms, status 0",
            "other",
            "perf: linux run 2: wine returned 10850 ms, every Wine process ended 14150 ms, status 0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            times(&lines, "perf: linux run", "every Wine process ended "),
            [14620, 14150]
        );
        assert_eq!(
            times(&lines, "perf: linux run", "wine returned "),
            [11320, 10850]
        );
    }

    #[test]
    fn median_is_the_middle_value() {
        assert_eq!(median(&[14620, 13960, 14150]), 14150);
        assert_eq!(median(&[3, 1]), 1);
        assert_eq!(median(&[]), 0);
    }

    #[test]
    fn exports_carry_the_wine_environment_quoted() {
        let text = exports().unwrap();
        assert_eq!(text.lines().count(), crate::wine::ENV.len());
        assert!(text.contains("export WINEPREFIX='/home/wine/.wine'\n"));
        assert!(text.contains(
            "export WINEDLLOVERRIDES='winebus.sys,winehid.sys,winebth.sys,wineusb.sys=d'\n"
        ));
    }
}
