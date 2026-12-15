//! `cargo xtask build`: kernel, initramfs, and the bootable `target/esp`
//! tree (P0-T1, P0-T2, P0-S1).

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::util::{self, Result};
use crate::{cpio, limine};

const KERNEL_TARGET: &str = "x86_64-unknown-none";

/// What the kernel should do after booting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootMode {
    /// Normal boot.
    Normal,
    /// Run the self-tests of a phase (or one named scenario of it), then
    /// exit QEMU.
    Test(u32, Option<&'static str>),
    /// Run the system-call fuzzer for `minutes` from `seed` (with the
    /// phase 1 test programs in the initramfs), then exit QEMU.
    Fuzz { minutes: u64, seed: u64 },
    /// Run the fork, thread and signal stress program for `minutes` from
    /// `seed` (Phase 3 acceptance item 4), then exit QEMU.
    Stress { minutes: u64, seed: u64 },
    /// A normal boot of a kernel built with debug tracing, these `trace=`
    /// words on its command line (`cargo xtask run --trace`, ADR 0043).
    Traced(&'static str),
    /// The release kernel with this command line. Only for checking that
    /// it ignores test and trace options (SR-21, ADR 0043).
    ReleaseWith(&'static str),
}

impl BootMode {
    /// The kernel's Cargo features for this boot. A release (normal)
    /// kernel has none: no self-tests and no tracing (SR-21).
    pub fn kernel_features(self) -> &'static [&'static str] {
        match self {
            BootMode::Normal | BootMode::ReleaseWith(_) => &[],
            BootMode::Traced(_) => &["debug-tracing"],
            BootMode::Test(..) | BootMode::Fuzz { .. } | BootMode::Stress { .. } => {
                &["selftest", "debug-tracing"]
            }
        }
    }
}

/// The files of a finished build, in the order they sit on the boot volume.
pub struct BootTree {
    /// `(path on the volume, contents)`, using `/` separators.
    pub files: Vec<(&'static str, Vec<u8>)>,
}

/// Paths on the boot volume. This is the layout from spec section 4.
pub const EFI_PATH: &str = "EFI/BOOT/BOOTX64.EFI";
pub const CONFIG_PATH: &str = "boot/limine.conf";
pub const KERNEL_PATH: &str = "boot/keel-kernel";
pub const INITRAMFS_PATH: &str = "boot/initramfs.cpio";

/// Rust flags for code built for the Keel target (with `--target`,
/// RUSTFLAGS do not apply to host build scripts):
///  - frame pointers for backtraces (spec section 15; SR-17);
///  - path remapping so no host or home-directory path ends up in the
///    image (SR-30, SR-37).
fn target_flags(root: &Path) -> Vec<String> {
    let mut flags = vec![
        "-Cforce-frame-pointers=yes".to_string(),
        format!("--remap-path-prefix={}=/keel", root.display()),
    ];
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|home| home.join(".cargo")))
    {
        flags.push(format!(
            "--remap-path-prefix={}=/cargo",
            cargo_home.display()
        ));
    }
    if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|home| home.join(".rustup")))
    {
        flags.push(format!(
            "--remap-path-prefix={}=/rustup",
            rustup_home.display()
        ));
    }

    flags
}

/// Where builds go: `target/` in the workspace, unless
/// [`set_build_dir`] chose another (`cargo xtask repro`, P4-S6).
static BUILD_DIR: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// Sends every later build (kernel, system programs, test programs) to
/// `dir`, each in its usual place below it.
pub fn set_build_dir(dir: &Path) {
    *BUILD_DIR.lock().unwrap_or_else(|e| e.into_inner()) = Some(dir.to_path_buf());
}

/// The directory builds go to: `target/`, or the one [`set_build_dir`]
/// set.
pub fn build_dir(root: &Path) -> PathBuf {
    BUILD_DIR
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| root.join("target"))
}

/// Compiles the kernel with `features` and returns the path of the ELF
/// file.
pub fn build_kernel(root: &Path, features: &[&str]) -> Result<PathBuf> {
    // 0x1f separates CARGO_ENCODED_RUSTFLAGS entries (Cargo book,
    // "Environment variables").
    let mut command = Command::new(util::cargo());
    command
        .current_dir(root)
        .args(["build", "--release", "--locked", "--package", "keel-kernel"])
        .args(["--target", KERNEL_TARGET])
        .arg("--target-dir")
        .arg(build_dir(root))
        .env("CARGO_ENCODED_RUSTFLAGS", target_flags(root).join("\x1f"));
    if !features.is_empty() {
        command.args(["--features", &features.join(",")]);
    }
    util::run(&mut command)?;
    Ok(build_dir(root)
        .join(KERNEL_TARGET)
        .join("release")
        .join("keel-kernel"))
}

/// A program from `user/tests`, placed in the initramfs of test builds
/// only. The kernel self-tests run it with the same arguments.
pub struct TestProgram {
    /// Path inside the initramfs.
    pub path: &'static str,
    /// Binary name in `user/tests`.
    pub binary: &'static str,
    /// Arguments after argv[0], and the environment, for a passing run.
    pub args: &'static [&'static str],
    pub env: &'static [(&'static str, &'static str)],
    /// Standard input for the Linux run (Keel's self-test types it).
    pub stdin: &'static [u8],
    /// Whether it also runs natively on the Linux host. Only the fuzzer
    /// does not: random system calls must never reach a real kernel.
    pub host: bool,
}

pub const TEST_PROGRAMS: &[TestProgram] = &[
    // The escape suite (`user/sectests`, P3-S8, ADR 0047): Keel only, run
    // by `sec.escape` from copies inside a compartment.
    TestProgram {
        path: "sec/escfs",
        binary: "escfs",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "sec/escproc",
        binary: "escproc",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "sec/esccalls",
        binary: "esccalls",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "sec/esclimits",
        binary: "esclimits",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "sec/escneighbour",
        binary: "escneighbour",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/fuzz",
        binary: "fuzz",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/fifopeer",
        binary: "fifopeer",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/kmemhog",
        binary: "kmemhog",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/lockshare",
        binary: "lockshare",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/wbrace",
        binary: "wbrace",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/waiter",
        binary: "waiter",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/forkstorm",
        binary: "forkstorm",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/startup",
        binary: "startup",
        args: &["alpha"],
        env: &[("KEEL_TEST", "1")],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/syscalls",
        binary: "syscalls",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/reserve",
        binary: "reserve",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/maplimit",
        binary: "maplimit",
        args: &["hint"],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/fileflood",
        binary: "fileflood",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/reservecall",
        binary: "reservecall",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    // The toy PE loader (Phase 2). Not run on its own on the host: the PE
    // fixtures are run through it there (`qemu::test_user_programs_on_host`).
    TestProgram {
        path: "test/peldr",
        binary: "peldr",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/dirconfine",
        binary: "dirconfine",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/compprobe",
        binary: "compprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/hog",
        binary: "hog",
        args: &["8"],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/tmpquota",
        binary: "tmpquota",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/filemap",
        binary: "filemap",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/sharemap",
        binary: "sharemap",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/mapexec",
        binary: "mapexec",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/fsprobe",
        binary: "fsprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/fdprobe",
        binary: "fdprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/procprobe",
        binary: "procprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/pipeprobe",
        binary: "pipeprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/epollprobe",
        binary: "epollprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/sockprobe",
        binary: "sockprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/scmprobe",
        binary: "scmprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/ttyprobe",
        binary: "ttyprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/jobprobe",
        binary: "jobprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/stopprobe",
        binary: "stopprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/scriptprobe",
        binary: "scriptprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/pidprobe",
        binary: "pidprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    // P3-S2 (ADR 0040): the native launch interface, Keel's own.
    TestProgram {
        path: "test/launchprobe",
        binary: "launchprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    // P3-S7 (ADR 0044): memfd sealing, as Linux.
    TestProgram {
        path: "test/sealprobe",
        binary: "sealprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    // P3-S4 (ADR 0042): one compartment under load, another responsive.
    TestProgram {
        path: "test/loadprobe",
        binary: "loadprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    // P3-S3 (ADR 0041): allowlist profiles, Keel's own.
    TestProgram {
        path: "test/profileprobe",
        binary: "profileprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    // P3-S1: two compartments side by side (security acceptance P3 item 2).
    TestProgram {
        path: "test/sidebyside",
        binary: "sidebyside",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    // Review 3, finding 1: a kept pty node and another compartment's pty.
    TestProgram {
        path: "test/ptykeep",
        binary: "ptykeep",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    // Review 3, finding 2: page-cache frames left charged to no one.
    TestProgram {
        path: "test/cacheleak",
        binary: "cacheleak",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    // Review 3, finding 4: socket calls and the handle's rights.
    TestProgram {
        path: "test/sockrights",
        binary: "sockrights",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/fifoprobe",
        binary: "fifoprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/spawnprobe",
        binary: "spawnprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/sleepprobe",
        binary: "sleepprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/shellprobe",
        binary: "shellprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    // Needs the console as its terminal: Keel only.
    TestProgram {
        path: "test/ctrlc",
        binary: "ctrlc",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/execprobe",
        binary: "execprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/forkprobe",
        binary: "forkprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/badexec",
        binary: "badexec",
        args: &[],
        env: &[],
        stdin: b"",
        host: false,
    },
    TestProgram {
        path: "test/threadprobe",
        binary: "threadprobe",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/nap",
        binary: "nap",
        args: &["10"],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/forger",
        binary: "forger",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/conflood",
        binary: "conflood",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/longcall",
        binary: "longcall",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/rights",
        binary: "rights",
        args: &[],
        env: &[],
        stdin: b"",
        host: true,
    },
    TestProgram {
        path: "test/readline",
        binary: "readline",
        args: &[],
        env: &[],
        stdin: b"keel\n",
        host: true,
    },
];

/// A prebuilt test binary checked into the repository (built elsewhere by
/// a pinned recipe), placed in the initramfs of test builds only.
pub struct TestFixture {
    /// Path inside the initramfs.
    pub path: &'static str,
    /// The binary and its recorded SHA-256 (`sha256sum` format), relative to
    /// the workspace root.
    pub file: &'static str,
    pub hash_file: &'static str,
    /// What it must print on standard output; `None` for a file that is
    /// not run on its own (the dynamic linker).
    pub stdout: Option<&'static str>,
    /// Under Linux, run it through this fixture (its initramfs path) as a
    /// command, `interpreter program`: the host has no musl dynamic linker
    /// at the path the program names, but musl's can be run directly.
    pub host_via: Option<&'static str>,
}

/// Phase 1 acceptance item 1: musl "hello world", built from
/// fixtures/musl-hello by its Dockerfile.
/// P3-T2: the same, dynamically linked, with musl's dynamic linker at the
/// path its PT_INTERP names; both from fixtures/musl-dynamic.
pub const TEST_FIXTURES: &[TestFixture] = &[
    TestFixture {
        path: "test/musl-hello",
        file: "fixtures/musl-hello/hello",
        hash_file: "fixtures/musl-hello/hello.sha256",
        stdout: Some("Hello from musl on Keel\n"),
        host_via: None,
    },
    TestFixture {
        path: "test/musl-dynamic",
        file: "fixtures/musl-dynamic/hello",
        hash_file: "fixtures/musl-dynamic/hello.sha256",
        stdout: Some("Hello from dynamically linked musl on Keel\n"),
        host_via: Some("lib/ld-musl-x86_64.so.1"),
    },
    // P3-T7: a program with a shared library of its own, which musl's
    // dynamic linker finds in /lib (its default path) and maps from the
    // file.
    TestFixture {
        path: "test/musl-greet",
        file: "fixtures/musl-dynamic/greet",
        hash_file: "fixtures/musl-dynamic/greet.sha256",
        stdout: Some("Hello from a musl shared library on Keel (count 3)\n"),
        host_via: Some("lib/ld-musl-x86_64.so.1"),
    },
    // P3-T4: POSIX threads on musl (mutex, condition variable, TLS,
    // join, and exit_group ending a blocked and a spinning thread).
    TestFixture {
        path: "test/musl-threads",
        file: "fixtures/musl-dynamic/threads",
        hash_file: "fixtures/musl-dynamic/threads.sha256",
        stdout: Some("threads: 4 workers, counter 40000, results 100, thread-local values kept\n"),
        host_via: Some("lib/ld-musl-x86_64.so.1"),
    },
    // P3-T6: signal delivery on musl (handlers, masks, the alternate
    // stack, faults with an edited context, FPU state, default actions,
    // per-thread signals and EINTR).
    TestFixture {
        path: "test/musl-signals",
        file: "fixtures/musl-dynamic/signals",
        hash_file: "fixtures/musl-dynamic/signals.sha256",
        stdout: Some("signals: 24 checks passed\n"),
        host_via: Some("lib/ld-musl-x86_64.so.1"),
    },
    // Phase 3 acceptance item 2: POSIX threads, signal handlers on each
    // thread's alternate stack, and a Unix socket to a forked child, in
    // one dynamically linked musl program.
    TestFixture {
        path: "test/musl-acceptance2",
        file: "fixtures/musl-dynamic/acceptance2",
        hash_file: "fixtures/musl-dynamic/acceptance2.sha256",
        stdout: Some(
            "acceptance2: 4 threads took signals on their own alternate stacks; sum 10028 from a forked child over a Unix socket\n",
        ),
        host_via: Some("lib/ld-musl-x86_64.so.1"),
    },
    // Phase 3 acceptance item 4: the fork, thread and signal stress
    // program, static so that it runs in a compartment with an empty tree.
    // Under Linux it runs for its default 5 seconds.
    TestFixture {
        path: "test/musl-stress",
        file: "fixtures/musl-dynamic/stress",
        hash_file: "fixtures/musl-dynamic/stress.sha256",
        stdout: Some("stress: passed\n"),
        host_via: None,
    },
    TestFixture {
        path: "lib/libkeelgreet.so",
        file: "fixtures/musl-dynamic/libkeelgreet.so",
        hash_file: "fixtures/musl-dynamic/libkeelgreet.sha256",
        stdout: None,
        host_via: None,
    },
    TestFixture {
        path: "lib/ld-musl-x86_64.so.1",
        file: "fixtures/musl-dynamic/ld-musl-x86_64.so.1",
        hash_file: "fixtures/musl-dynamic/ld-musl.sha256",
        stdout: None,
        host_via: None,
    },
    // P3-T13 part 2: static BusyBox 1.37.0 (fixtures/busybox, built by the
    // owner from the pinned source). At /bin/busybox, the path it was
    // configured with (CONFIG_BUSYBOX_EXEC_PATH), which `--install`
    // links its applets to. Not run on the host.
    TestFixture {
        path: "bin/busybox",
        file: "fixtures/busybox/busybox",
        hash_file: "fixtures/busybox/busybox.sha256",
        stdout: None,
        host_via: None,
    },
];

/// Phase 2: Windows executables, run through `peldr` (not natively), with
/// what they print. In the initramfs of the phase 2 test image only, at
/// `path` (`peldr_only_in_phase_2`); phase 4 runs a copy under Wine.
pub const PE_FIXTURES: &[TestFixture] = &[TestFixture {
    path: "winetest/hello.exe",
    file: "winetest/hello-console/hello.exe",
    hash_file: "winetest/hello-console/hello.sha256",
    stdout: Some("Hello from a Windows executable on Keel\r\n"),
    host_via: None,
}];

/// The phase 3 scenario that runs BusyBox's own test suite (ADR 0034).
pub const BUSYBOX_SUITE: &str = "busybox_testsuite";

/// Where the suite goes in the initramfs: `runtest` wants the busybox
/// binary and its `.config` one directory above `testsuite/`.
const BUSYBOX_SUITE_DIR: &str = "test/bb";

/// BusyBox's test suite for its scenario's boot (ADR 0034):
/// `test/bb/busybox` and `test/bb/.config` (the build's), the members of
/// `fixtures/busybox/testsuite.tar` (checked against `testsuite.sha256`)
/// with their modes under `test/bb/`, and the tests expected to pass on
/// Keel (`fixtures/busybox/keel-expected.txt`) as `test/bb/expected.txt`.
fn add_busybox_suite(root: &Path, archive: &mut cpio::Archive) -> Result<()> {
    let busybox = TEST_FIXTURES
        .iter()
        .find(|f| f.path == "bin/busybox")
        .ok_or("the busybox fixture is missing")?;
    archive.add_file(
        &format!("{BUSYBOX_SUITE_DIR}/busybox"),
        load_fixture(root, busybox)?,
    );
    archive.add_file(
        &format!("{BUSYBOX_SUITE_DIR}/.config"),
        util::read(&root.join("fixtures/busybox/busybox.config"))?,
    );
    let suite = TestFixture {
        path: "",
        file: "fixtures/busybox/testsuite.tar",
        hash_file: "fixtures/busybox/testsuite.sha256",
        stdout: None,
        host_via: None,
    };
    for entry in crate::tar::read(&load_fixture(root, &suite)?)? {
        let path = format!("{BUSYBOX_SUITE_DIR}/{}", entry.path);
        match entry.kind {
            crate::tar::Kind::File(data) => archive.add_file_mode(&path, data, entry.mode),
            crate::tar::Kind::Directory => archive.add_dir(&path),
            crate::tar::Kind::Symlink(_) => {
                return Err(format!("{path}: the BusyBox suite has no symbolic links").into());
            }
        }
    }
    archive.add_file(
        &format!("{BUSYBOX_SUITE_DIR}/expected.txt"),
        util::read(&root.join("fixtures/busybox/keel-expected.txt"))?,
    );
    Ok(())
}

/// Where the built Wine goes in the image (P4-T3, P4-T4): a compartment
/// root of its own, laid out as Wine was built for it (ADR 0054).
/// - `/apps/wine`, the base image: the `wine/` tree as `/opt/wine` (the
///   `--prefix` it was configured with, wine/build/Dockerfile), musl's
///   dynamic linker, and empty `/tmp` and `/dev`;
/// - `/apps/wine-prefix`, laid over it: the prefix template's `prefix/` as
///   `/home/wine/.wine`, the manifest's `WINEPREFIX`.
const WINE_PARTS: [(&crate::wine::Asset, &str, &str); 2] = [
    (&crate::wine::TREE, "wine", "apps/wine/opt/wine"),
    (
        &crate::wine::PREFIX,
        "prefix",
        "apps/wine-prefix/home/wine/.wine",
    ),
];

/// The prefix's record of when it was last brought up to date with
/// `wine.inf`. wineboot's `update_wineprefix` (programs/wineboot/
/// wineboot.c, line 1638) reruns the whole wine.inf installation
/// through rundll32 unless it holds wine.inf's modification time, and
/// `update_timestamp` (lines 121-160; line 137) skips that for good when it starts
/// with "disable". The template holds the time of the wine.inf of the
/// build that made it (1796587119, 2026-12-06), which is not the pinned
/// tree's (2026-12-02), and Keel's image files carry the time they were
/// unpacked anyway; so every launch would reinstall. The template was
/// made by this same Wine and is pinned with it (ADR 0053), so it is
/// complete: it says "disable" in the image (ADR 0056).
const PREFIX_TIMESTAMP: &str = ".update-timestamp";

/// Wine's network drivers, disabled in the prefix (ADR 0056). services.exe
/// starts every service whose Start is boot, system or automatic
/// (programs/services/services.c, `scmdatabase_autostart_services`,
/// lines 429-432), and these two are automatic (2) in the template. With
/// no network before Phase 7 (spec section 3, never implemented:
/// "Sockets other than AF_UNIX ... No network before Phase 7"), their
/// interface enumeration fails (musl's if_nameindex and getifaddrs use
/// AF_NETLINK, EAFNOSUPPORT on Keel), and winedevice.exe hosting them
/// then crashed in RtlAllocateHeap with a null heap, which started
/// winedbg and kept the session alive. Disabled (SERVICE_DISABLED, 4:
/// include/winnt.h, line 6135), they are not started.
const NO_NETWORK_SERVICES: &[&str] = &["NDIS", "nsiproxy"];

/// Sets `"Start"=dword:00000004` in each named service's key of a Wine
/// registry file (`[System\\ControlSet001\\Services\\<name>]`, one
/// value a line, the key's block ending at a blank line). A key or a
/// Start value that is not there is an error, so a changed template
/// cannot pass unnoticed.
fn disable_services(reg: &[u8], names: &[&str]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(reg).map_err(|_| "system.reg is not UTF-8")?;
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    for name in names {
        let header = format!("[System\\\\ControlSet001\\\\Services\\\\{name}] ");
        let start = lines
            .iter()
            .position(|l| l.starts_with(&header))
            .ok_or_else(|| format!("system.reg: no key for service {name}"))?;
        let value = lines[start + 1..]
            .iter()
            .take_while(|l| !l.is_empty())
            .position(|l| l.starts_with("\"Start\"=dword:"))
            .ok_or_else(|| format!("system.reg: service {name} has no Start value"))?;
        lines[start + 1 + value] = "\"Start\"=dword:00000004".to_string();
    }
    Ok(lines.join("\n").into_bytes())
}

/// The manifest of the phase 4 Wine environment check, in the image.
pub const WINE_ENV_MANIFEST: &str = "apps/wine-env.toml";

/// Adds the built Wine and its prefix template (`xtask/src/wine.rs`, each
/// verified by SHA-256) to the image as Wine's compartment root, with the
/// manifest that checks its environment.
fn add_wine(root: &Path, archive: &mut cpio::Archive, launchprobe: Option<Vec<u8>>) -> Result<()> {
    for (asset, top, dest) in WINE_PARTS {
        for entry in crate::wine::members(asset)? {
            let rest = if entry.path == top {
                ""
            } else if let Some(rest) = entry.path.strip_prefix(&format!("{top}/")) {
                rest
            } else {
                return Err(format!("{}: {} is outside {top}/", asset.name, entry.path).into());
            };
            let path = if rest.is_empty() {
                dest.to_string()
            } else {
                format!("{dest}/{rest}")
            };
            match entry.kind {
                crate::tar::Kind::File(_) if rest == PREFIX_TIMESTAMP && top == "prefix" => {
                    archive.add_file_mode(&path, b"disable\n".to_vec(), entry.mode);
                }
                crate::tar::Kind::File(data) if rest == "system.reg" && top == "prefix" => {
                    let edited = disable_services(&data, NO_NETWORK_SERVICES)?;
                    archive.add_file_mode(&path, edited, entry.mode);
                }
                crate::tar::Kind::File(data) => archive.add_file_mode(&path, data, entry.mode),
                crate::tar::Kind::Directory => archive.add_dir(&path),
                crate::tar::Kind::Symlink(target) => archive.add_symlink(&path, &target),
            }
        }
    }
    // musl's dynamic linker, which is also its libc: Wine's programs name
    // it as their interpreter, /lib/ld-musl-x86_64.so.1, and as the
    // library libc.musl-x86_64.so.1 (DT_NEEDED), which Alpine provides as
    // a link to it. The fixture's is musl 1.2.6-r3, from the same pinned
    // Alpine image the Wine build used (fixtures/musl-dynamic).
    let loader = TEST_FIXTURES
        .iter()
        .find(|f| f.path == "lib/ld-musl-x86_64.so.1")
        .ok_or("the musl dynamic linker fixture is missing")?;
    archive.add_file(
        "apps/wine/lib/ld-musl-x86_64.so.1",
        load_fixture(root, loader)?,
    );
    archive.add_symlink("apps/wine/lib/libc.musl-x86_64.so.1", "ld-musl-x86_64.so.1");
    // libgcc_s.so.1, which ntdll.so needs (P4-T6): Alpine's own, from the
    // libgcc package the Wine build pins (fixtures/libgcc), where Alpine
    // installs it and with its mode, on musl's default library path.
    archive.add_file_mode(
        "apps/wine/usr/lib/libgcc_s.so.1",
        load_fixture(root, &WINE_LIBGCC)?,
        0o644,
    );
    archive.add_dir("apps/wine/tmp");
    archive.add_dir("apps/wine/dev");
    // The check runs launchprobe inside the compartment: a copy in the
    // base image, as nothing outside the root can be run.
    if let Some(launchprobe) = launchprobe {
        archive.add_file("apps/wine/test/launchprobe", launchprobe);
    }
    // P4-T8: the Phase 2 hello.exe (winetest/hello-console), for Wine.
    archive.add_file_mode(
        "apps/wine/test/hello.exe",
        load_fixture(root, &PE_FIXTURES[0])?,
        0o644,
    );
    // P4-T9: Windows exception handling (fixtures/seh, built with Clang).
    archive.add_file_mode(
        "apps/wine/test/seh.exe",
        load_fixture(root, &WINE_SEH)?,
        0o644,
    );
    // Phase 4 acceptance: a child Windows process read through a pipe
    // (fixtures/pipes).
    archive.add_file_mode(
        "apps/wine/test/pipes.exe",
        load_fixture(root, &WINE_PIPES)?,
        0o644,
    );
    // P4-S4 and P4-S5: the hostile Windows program (fixtures/hostile).
    archive.add_file_mode(
        "apps/wine/test/hostile.exe",
        load_fixture(root, &WINE_HOSTILE)?,
        0o644,
    );
    // P4-T7: a C program built with MinGW-w64 (fixtures/hello-crt), which
    // Wine reads as a file, so it needs no execute bit.
    archive.add_file_mode(
        "apps/wine/test/hello-crt.exe",
        load_fixture(root, &WINE_HELLO_CRT)?,
        0o644,
    );
    archive.add_file(
        WINE_ENV_MANIFEST,
        crate::wine::manifest(
            "wine-env",
            "/test/launchprobe",
            &["child", "wineenv"],
            &[],
            "/apps/wine",
            "/apps/wine-prefix",
            "ephemeral",
        )
        .into_bytes(),
    );
    // P4-S1: Wine's base image is sealed in its compartment (ADR 0061).
    archive.add_file(
        WINE_SEALED_MANIFEST,
        crate::wine::manifest(
            "wine-sealed",
            "/test/launchprobe",
            &["child", "winesealed"],
            &[],
            "/apps/wine",
            "/apps/wine-prefix",
            "ephemeral",
        )
        .into_bytes(),
    );
    // P4-T5: wineserver alone, in the foreground (-f), persistent (-p:
    // with no client it would never time out anyway, server/process.c
    // arms the exit timer only when the last client ends) and with its
    // debug output on (-d1). It opens /dev/null first
    // (server/request.c, open_master_socket).
    archive.add_file(
        WINE_SERVER_MANIFEST,
        crate::wine::manifest(
            "wine-server",
            "/opt/wine/bin/wineserver",
            &["-f", "-p", "-d1"],
            &["null"],
            "/apps/wine",
            "/apps/wine-prefix",
            "ephemeral",
        )
        .into_bytes(),
    );
    // P4-T6: Wine's first client, the spec's first program.
    archive.add_file(
        WINE_HELLO_MANIFEST,
        crate::wine::manifest(
            "wine-hello",
            "/opt/wine/bin/wine",
            &["cmd", "/c", "echo", "hello"],
            &["null"],
            "/apps/wine",
            "/apps/wine-prefix",
            "ephemeral",
        )
        .into_bytes(),
    );
    // P4-T9: access violations, a __finally, a division by zero and a C++
    // exception, caught by the program's own handlers.
    archive.add_file(
        WINE_SEH_MANIFEST,
        crate::wine::manifest(
            "wine-seh",
            "/opt/wine/bin/wine",
            &["/test/seh.exe"],
            &["null"],
            "/apps/wine",
            "/apps/wine-prefix",
            "ephemeral",
        )
        .into_bytes(),
    );
    // P4-T8: the Phase 2 program, which peldr ran, under Wine instead.
    archive.add_file(
        WINE_CONSOLE_MANIFEST,
        crate::wine::manifest(
            "wine-console",
            "/opt/wine/bin/wine",
            &["/test/hello.exe"],
            &["null"],
            "/apps/wine",
            "/apps/wine-prefix",
            "ephemeral",
        )
        .into_bytes(),
    );
    // P4-T7: a normal C program (printf, malloc, file I/O, a second
    // thread), given to Wine by its path in the compartment's root.
    archive.add_file(
        WINE_CRT_MANIFEST,
        crate::wine::manifest(
            "wine-crt",
            "/opt/wine/bin/wine",
            &["/test/hello-crt.exe"],
            &["null"],
            "/apps/wine",
            "/apps/wine-prefix",
            "ephemeral",
        )
        .into_bytes(),
    );
    // Phase 4 acceptance: pipes.exe starts itself as a child and reads its
    // output through a pipe.
    archive.add_file(
        WINE_PIPES_MANIFEST,
        crate::wine::manifest(
            "wine-pipes",
            "/opt/wine/bin/wine",
            &["/test/pipes.exe"],
            &["null"],
            "/apps/wine",
            "/apps/wine-prefix",
            "ephemeral",
        )
        .into_bytes(),
    );
    // P4-S4: the hostile program's escape attempts, and the neighbour they
    // aim at; P4-S5: the two twins run at once. Each in a Wine
    // compartment of its own, as any Windows program is run.
    for (manifest, name, args) in WINE_HOSTILE_MANIFESTS {
        let mut argv = vec!["/test/hostile.exe"];
        argv.extend_from_slice(args);
        archive.add_file(
            manifest,
            crate::wine::manifest(
                name,
                "/opt/wine/bin/wine",
                &argv,
                &["null"],
                "/apps/wine",
                "/apps/wine-prefix",
                "ephemeral",
            )
            .into_bytes(),
        );
    }
    Ok(())
}

/// Wine's compartment exactly as the phase 4 image carries it (`add_wine`:
/// `apps/wine`, the base, and `apps/wine-prefix`, the prefix template, with
/// the test programs and manifests), less the launchprobe check program,
/// which only the Keel image needs. `cargo xtask perf` lays it at a Linux
/// guest's root (P4-T10).
pub fn wine_compartment() -> Result<cpio::Archive> {
    let mut archive = cpio::Archive::default();
    add_wine(&util::workspace_root(), &mut archive, None)?;
    Ok(archive)
}

/// The static BusyBox fixture (`fixtures/busybox`), checked against its
/// recorded SHA-256: the Linux guest's shell for `cargo xtask perf`.
pub fn busybox() -> Result<Vec<u8>> {
    let fixture = TEST_FIXTURES
        .iter()
        .find(|f| f.path == "bin/busybox")
        .ok_or("the BusyBox fixture is not among the test fixtures")?;
    load_fixture(&util::workspace_root(), fixture)
}

/// The manifest that runs `wine cmd /c echo hello` (P4-T6), in the image.
pub const WINE_HELLO_MANIFEST: &str = "apps/wine-hello.toml";

/// The manifest that runs launchprobe's `winesealed` check in Wine's
/// compartment (P4-S1), in the image.
pub const WINE_SEALED_MANIFEST: &str = "apps/wine-sealed.toml";

/// The manifest that runs `wine /test/seh.exe` (P4-T9), in the image.
pub const WINE_SEH_MANIFEST: &str = "apps/wine-seh.toml";

/// `seh.exe` (P4-T9): built by fixtures/seh's Dockerfile with Clang for the
/// MinGW-w64 target, as GCC has no `__try`.
const WINE_SEH: TestFixture = TestFixture {
    path: "apps/wine/test/seh.exe",
    file: "fixtures/seh/seh.exe",
    hash_file: "fixtures/seh/seh.sha256",
    stdout: None,
    host_via: None,
};

/// The manifest that runs `wine /test/pipes.exe` (Phase 4 acceptance), in
/// the image.
pub const WINE_PIPES_MANIFEST: &str = "apps/wine-pipes.toml";

/// `pipes.exe` (Phase 4 acceptance): built by fixtures/pipes's Dockerfile
/// with the MinGW-w64 packages the Wine build pins.
const WINE_PIPES: TestFixture = TestFixture {
    path: "apps/wine/test/pipes.exe",
    file: "fixtures/pipes/pipes.exe",
    hash_file: "fixtures/pipes/pipes.sha256",
    stdout: None,
    host_via: None,
};

/// `hostile.exe` (P4-S4, P4-S5): built by fixtures/hostile's Dockerfile
/// with the MinGW-w64 packages the Wine build pins.
const WINE_HOSTILE: TestFixture = TestFixture {
    path: "apps/wine/test/hostile.exe",
    file: "fixtures/hostile/hostile.exe",
    hash_file: "fixtures/hostile/hostile.sha256",
    stdout: None,
    host_via: None,
};

/// The hostile program's manifests (P4-S4, P4-S5): the path in the image,
/// the manifest's name (its ephemeral root is `/run/keel/<name>-<pid>`,
/// which the kernel's tests find by name) and `hostile.exe`'s arguments.
pub const WINE_HOSTILE_MANIFESTS: [(&str, &str, &[&str]); 4] = [
    ("apps/wine-neighbour.toml", "wine-neighbour", &["neighbour"]),
    ("apps/wine-hostile.toml", "wine-hostile", &["escape"]),
    ("apps/wine-twin-a.toml", "wine-twin-a", &["twin", "a"]),
    ("apps/wine-twin-b.toml", "wine-twin-b", &["twin", "b"]),
];

/// The manifest that runs `wine /test/hello.exe` (P4-T8), in the image.
pub const WINE_CONSOLE_MANIFEST: &str = "apps/wine-console.toml";

/// The manifest that runs `wine /test/hello-crt.exe` (P4-T7), in the image.
pub const WINE_CRT_MANIFEST: &str = "apps/wine-crt.toml";

/// `hello-crt.exe` (P4-T7): built by fixtures/hello-crt's Dockerfile with
/// the MinGW-w64 packages the Wine build pins.
const WINE_HELLO_CRT: TestFixture = TestFixture {
    path: "apps/wine/test/hello-crt.exe",
    file: "fixtures/hello-crt/hello-crt.exe",
    hash_file: "fixtures/hello-crt/hello-crt.sha256",
    stdout: None,
    host_via: None,
};

/// `libgcc_s.so.1` for Wine's root (ADR 0056): from Alpine's
/// libgcc-15.2.0-r5, the package the Wine build pins.
const WINE_LIBGCC: TestFixture = TestFixture {
    path: "apps/wine/usr/lib/libgcc_s.so.1",
    file: "fixtures/libgcc/libgcc_s.so.1",
    hash_file: "fixtures/libgcc/libgcc_s.sha256",
    stdout: None,
    host_via: None,
};

/// The manifest that runs wineserver alone (P4-T5), in the image.
pub const WINE_SERVER_MANIFEST: &str = "apps/wine-server.toml";

/// Reads a fixture and checks it against its recorded SHA-256 (SR-29: every
/// input is verified); a mismatch stops the build.
pub fn load_fixture(root: &Path, fixture: &TestFixture) -> Result<Vec<u8>> {
    let data = util::read(&root.join(fixture.file))?;
    let recorded = String::from_utf8(util::read(&root.join(fixture.hash_file))?)?;
    let expected = recorded.split_whitespace().next().unwrap_or("");
    let actual = util::sha256_hex(&data);
    if actual != expected {
        return Err(format!(
            "{}: SHA-256 {actual} does not match {} ({expected})",
            fixture.file, fixture.hash_file
        )
        .into());
    }
    Ok(data)
}

/// Compiles the user test programs (static, non-PIE ELF executables for
/// the Linux x86-64 ABI) and returns the path of each, in `TEST_PROGRAMS`
/// order.
///
/// They use their own target directory: their flags differ from the
/// kernel's, and sharing one would rebuild both every time.
pub fn build_user_tests(root: &Path) -> Result<Vec<PathBuf>> {
    let target_dir = build_dir(root).join("user");
    let mut flags = target_flags(root);
    // Fixed-address executables (ET_EXEC): no load bias until ASLR
    // (P1-S5). Debug info is stripped; symbols stay for backtraces.
    flags.push("-Crelocation-model=static".to_string());
    flags.push("-Cstrip=debuginfo".to_string());
    util::run(
        Command::new(util::cargo())
            .current_dir(root)
            .args([
                "build",
                "--release",
                "--locked",
                "--package",
                "keel-user-tests",
                // The escape suite (P3-S8, ADR 0047).
                "--package",
                "keel-sectests",
                "--package",
                "keel-peldr",
                // Beside the tests, so the host's shellprobe finds it.
                "--package",
                "keel-shell",
            ])
            .args(["--target", KERNEL_TARGET])
            .arg("--target-dir")
            .arg(&target_dir)
            .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f")),
    )?;
    let out = target_dir.join(KERNEL_TARGET).join("release");
    Ok(TEST_PROGRAMS.iter().map(|p| out.join(p.binary)).collect())
}

/// Keel's own system programs (P3-T13, ADR 0032), in the initramfs of
/// every build: (path inside it, package and binary name).
pub const SYSTEM_PROGRAMS: &[(&str, &str)] = &[
    ("sbin/keel-init", "keel-init"),
    ("bin/keel-shell", "keel-shell"),
    ("sbin/keel-launch", "keel-launch"),
];

/// Compiles the system programs as the user tests are (static, non-PIE,
/// the same target directory and flags) and returns the path of each, in
/// `SYSTEM_PROGRAMS` order.
pub fn build_system_programs(root: &Path) -> Result<Vec<PathBuf>> {
    let target_dir = build_dir(root).join("user");
    let mut flags = target_flags(root);
    flags.push("-Crelocation-model=static".to_string());
    flags.push("-Cstrip=debuginfo".to_string());
    let mut command = Command::new(util::cargo());
    command
        .current_dir(root)
        .args(["build", "--release", "--locked"]);
    for (_, package) in SYSTEM_PROGRAMS {
        command.args(["--package", package]);
    }
    util::run(
        command
            .args(["--target", KERNEL_TARGET])
            .arg("--target-dir")
            .arg(&target_dir)
            .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f")),
    )?;
    let out = target_dir.join(KERNEL_TARGET).join("release");
    Ok(SYSTEM_PROGRAMS
        .iter()
        .map(|(_, binary)| out.join(binary))
        .collect())
}

/// Target of the programs in `user/std-tests`, which use Rust's standard
/// library: static musl executables, as Phase 1 acceptance item 2 asks.
pub const STD_TARGET: &str = "x86_64-unknown-linux-musl";

/// A program from `user/std-tests`, placed in the initramfs of test builds
/// only, with the standard output it must print, the same on Linux and on
/// Keel.
pub struct StdProgram {
    /// Path inside the initramfs.
    pub path: &'static str,
    /// Binary name in `user/std-tests`.
    pub binary: &'static str,
    /// Its whole standard output.
    pub stdout: &'static str,
}

/// Phase 1 acceptance item 2: allocate 64 MB on the heap, touch every
/// page, print a checksum. The checksum is of fixed data, so it is known
/// in advance.
pub const STD_PROGRAMS: &[StdProgram] = &[StdProgram {
    path: "test/heap64",
    binary: "heap64",
    stdout: "heap64: 67108864 bytes in 16384 pages, checksum 0x7f282b735ac8d3f2\n",
}];

/// Compiles the `user/std-tests` programs and returns the path of each, in
/// `STD_PROGRAMS` order. They stay static PIE (the musl target's default),
/// so Keel loads them at a random bias.
///
/// They link with `rust-lld` and the target's bundled musl start files
/// (rustc `-Clink-self-contained`, on by default for this target), so no
/// C toolchain is needed and the build works on Windows too.
pub fn build_std_tests(root: &Path) -> Result<Vec<PathBuf>> {
    let target_dir = build_dir(root).join("std");
    let mut flags = target_flags(root);
    flags.push("-Clinker=rust-lld".to_string());
    flags.push("-Clinker-flavor=ld.lld".to_string());
    flags.push("-Cstrip=debuginfo".to_string());
    util::run(
        Command::new(util::cargo())
            .current_dir(root)
            .args([
                "build",
                "--release",
                "--locked",
                "--package",
                "keel-std-tests",
            ])
            .args(["--target", STD_TARGET])
            .arg("--target-dir")
            .arg(&target_dir)
            .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f")),
    )?;
    let out = target_dir.join(STD_TARGET).join("release");
    Ok(STD_PROGRAMS.iter().map(|p| out.join(p.binary)).collect())
}

/// Renders `limine.conf` with BLAKE2B hashes pinned on every loaded file
/// (SR-27; Limine CONFIG.md, "Paths": `path#<blake2b hash>`).
pub fn limine_conf(kernel: &[u8], initramfs: &[u8], mode: BootMode) -> String {
    let mut conf = String::new();
    conf.push_str("# Generated by `cargo xtask build`. Do not edit: the hashes below pin\n");
    conf.push_str("# the exact kernel and initramfs this file was built with (SR-27).\n");
    conf.push_str("timeout: 0\n");
    conf.push_str("hash_mismatch_panic: yes\n");
    conf.push_str("editor_enabled: no\n");
    conf.push('\n');
    conf.push_str("/Keel OS\n");
    conf.push_str("    protocol: limine\n");
    // KASLR (SR-16, P1-S5): the kernel is a relocatable (PIE) executable,
    // so Limine loads it at a random address at or above
    // 0xffffffff80000000, and also randomises the HHDM base (Limine
    // CONFIG.md, "kaslr", "randomise_hhdm_base": on by default with KASLR).
    conf.push_str("    kaslr: yes\n");
    conf.push_str(&format!(
        "    path: boot():/{KERNEL_PATH}#{}\n",
        util::blake2b_hex(kernel)
    ));
    conf.push_str(&format!(
        "    module_path: boot():/{INITRAMFS_PATH}#{}\n",
        util::blake2b_hex(initramfs)
    ));
    match mode {
        BootMode::Normal => {}
        BootMode::Traced(words) | BootMode::ReleaseWith(words) => {
            conf.push_str(&format!("    cmdline: {words}\n"))
        }
        BootMode::Test(phase, None) => conf.push_str(&format!("    cmdline: test={phase}\n")),
        BootMode::Fuzz { minutes, seed } => {
            conf.push_str(&format!("    cmdline: test=1 fuzz={minutes} seed={seed}\n"))
        }
        BootMode::Stress { minutes, seed } => conf.push_str(&format!(
            "    cmdline: test=3 stress={minutes} seed={seed}\n"
        )),
        BootMode::Test(phase, Some(scenario)) => {
            conf.push_str(&format!("    cmdline: test={phase} scenario={scenario}\n"))
        }
    }
    conf
}

/// Marker that precedes the enrolled config checksum in Limine's EFI
/// executable: 128 hex digits follow it, all `0` when none is enrolled
/// (Limine v12.9.6 `common/lib/config.c`, `CONFIG_B2SUM_SIGNATURE` and
/// `CONFIG_B2SUM_EMPTY`; the `limine enroll-config` command in
/// `host/limine.c` writes the same 128 bytes).
const CONFIG_B2SUM_SIGNATURE: &[u8] = b"++CONFIG_B2SUM_SIGNATURE++";

/// Enrols the BLAKE2B of `conf` into `efi`, as `limine enroll-config`
/// does, without needing that host tool (ADR 0010, audit finding 2).
/// Limine then refuses any other config: on a mismatch it panics before
/// reading it, and the config editor is disabled. Refuses an executable
/// with no marker, or more than one, or no hex-digit slot after it, so a
/// different Limine build cannot be patched in the wrong place.
pub fn enroll_config(efi: &mut [u8], conf: &[u8]) -> Result<()> {
    let marks: Vec<usize> = efi
        .windows(CONFIG_B2SUM_SIGNATURE.len())
        .enumerate()
        .filter(|(_, window)| *window == CONFIG_B2SUM_SIGNATURE)
        .map(|(at, _)| at)
        .collect();
    let [at] = marks[..] else {
        return Err(format!(
            "BOOTX64.EFI: expected one config checksum marker, found {}",
            marks.len()
        )
        .into());
    };
    let start = at + CONFIG_B2SUM_SIGNATURE.len();
    let slot = efi
        .get_mut(start..start + 128)
        .filter(|slot| slot.iter().all(u8::is_ascii_hexdigit))
        .ok_or("BOOTX64.EFI: no 128-digit checksum slot after the marker")?;
    slot.copy_from_slice(util::blake2b_hex(conf).as_bytes());
    Ok(())
}

/// Where `peldr`, the Phase 2 toy PE loader, is in a test image.
const PELDR_PATH: &str = "test/peldr";

/// Whether an image carries `peldr` and the PE fixtures it runs: only the
/// phase 2 test image, whose acceptance test runs `hello.exe` through it
/// (spec P4-T8: Wine runs Windows programs from Phase 4 on; owner's
/// decision of 2026-12-07, ADR 0058). Release images never carry it.
fn peldr_in_image(mode: BootMode) -> bool {
    matches!(mode, BootMode::Test(2, _))
}

/// Builds everything and returns the boot tree in memory.
pub fn build_tree(mode: BootMode) -> Result<BootTree> {
    let root = util::workspace_root();
    let limine = limine::ensure()?;
    let kernel = util::read(&build_kernel(&root, mode.kernel_features())?)?;

    let mut archive = cpio::Archive::default();
    archive.add_tree(&root.join("initramfs"))?;
    for ((path, _), binary) in SYSTEM_PROGRAMS.iter().zip(build_system_programs(&root)?) {
        archive.add_file(path, util::read(&binary)?);
    }
    // The test program the phase 4 Wine environment check runs inside
    // Wine's compartment (`add_wine`).
    let mut launchprobe = None;
    if let BootMode::Test(..) | BootMode::Fuzz { .. } | BootMode::Stress { .. } = mode {
        let peldr = peldr_in_image(mode);
        for (program, binary) in TEST_PROGRAMS.iter().zip(build_user_tests(&root)?) {
            let data = util::read(&binary)?;
            if program.path == "test/launchprobe" {
                launchprobe = Some(data.clone());
            }
            if program.path == PELDR_PATH && !peldr {
                continue;
            }
            archive.add_file(program.path, data);
        }
        for fixture in TEST_FIXTURES {
            archive.add_file(fixture.path, load_fixture(&root, fixture)?);
        }
        if peldr {
            for fixture in PE_FIXTURES {
                archive.add_file(fixture.path, load_fixture(&root, fixture)?);
            }
        }
        for (program, binary) in STD_PROGRAMS.iter().zip(build_std_tests(&root)?) {
            archive.add_file(program.path, util::read(&binary)?);
        }
    }
    if let BootMode::Test(..) | BootMode::Fuzz { .. } | BootMode::Stress { .. } = mode {
        let programs = crate::conformance::programs();
        archive.add_file(
            crate::conformance::LIST_PATH,
            crate::conformance::list_text(&programs),
        );
    }
    if let BootMode::Test(3, Some(BUSYBOX_SUITE)) = mode {
        add_busybox_suite(&root, &mut archive)?;
    }
    if let BootMode::Test(4, _) = mode {
        let launchprobe = launchprobe.ok_or("the launchprobe test program was not built")?;
        add_wine(&root, &mut archive, Some(launchprobe))?;
    }
    let initramfs = archive.to_bytes()?;

    let conf = limine_conf(&kernel, &initramfs, mode);
    // The pinned SHA-256 covers the file as downloaded; the shipped copy
    // differs only in the enrolled checksum (docs/DEPENDENCIES.md).
    let mut efi = util::read(&limine.bootx64_efi)?;
    enroll_config(&mut efi, conf.as_bytes())?;
    Ok(BootTree {
        files: vec![
            (EFI_PATH, efi),
            (CONFIG_PATH, conf.into_bytes()),
            (KERNEL_PATH, kernel),
            (INITRAMFS_PATH, initramfs),
        ],
    })
}

/// Builds everything and writes the tree to `target/esp`, replacing what
/// was there. Returns the directory.
pub fn build(mode: BootMode) -> Result<PathBuf> {
    write_esp(&build_tree(mode)?)
}

/// Writes `tree` to `target/esp`, replacing what was there. Returns the
/// directory.
pub fn write_esp(tree: &BootTree) -> Result<PathBuf> {
    let esp = util::workspace_root().join("target").join("esp");
    if esp.exists() {
        std::fs::remove_dir_all(&esp)?;
    }
    for (path, data) in &tree.files {
        util::write(&esp.join(path), data)?;
    }
    println!("xtask: boot tree written to {}", esp.display());
    Ok(esp)
}

#[cfg(test)]
mod tests {
    /// Only the named services' Start values change; another service's
    /// and every other line stay as they were.
    #[test]
    fn peldr_only_in_phase_2() {
        assert!(peldr_in_image(BootMode::Test(2, None)));
        assert!(peldr_in_image(BootMode::Test(2, Some("main"))));
        for mode in [
            BootMode::Normal,
            BootMode::Test(1, None),
            BootMode::Test(3, None),
            BootMode::Test(4, None),
            BootMode::Fuzz {
                minutes: 1,
                seed: 1,
            },
            BootMode::Stress {
                minutes: 1,
                seed: 1,
            },
            BootMode::Traced("trace=syscalls"),
            BootMode::ReleaseWith("test=2"),
        ] {
            assert!(!peldr_in_image(mode), "{mode:?}");
        }
    }

    #[test]
    fn disable_services_sets_only_their_start() {
        let reg = "WINE REGISTRY Version 2\n\n[System\\\\ControlSet001\\\\Services\\\\NDIS] 1\n#time=1\n\"Start\"=dword:00000002\n\"Type\"=dword:00000001\n\n[System\\\\ControlSet001\\\\Services\\\\PlugPlay] 1\n\"Start\"=dword:00000002\n";
        let out =
            String::from_utf8(super::disable_services(reg.as_bytes(), &["NDIS"]).unwrap()).unwrap();
        assert_eq!(
            out,
            reg.replacen("\"Start\"=dword:00000002", "\"Start\"=dword:00000004", 1)
        );
        // A missing key, or a key without Start, is an error.
        assert!(super::disable_services(reg.as_bytes(), &["nsiproxy"]).is_err());
        let no_start = "[System\\\\ControlSet001\\\\Services\\\\NDIS] 1\n\"Type\"=dword:00000001\n\n\"Start\"=dword:00000002\n";
        assert!(super::disable_services(no_start.as_bytes(), &["NDIS"]).is_err());
    }

    fn efi_with(slot: &[u8]) -> Vec<u8> {
        let mut efi = b"MZ...code...".to_vec();
        efi.extend_from_slice(CONFIG_B2SUM_SIGNATURE);
        efi.extend_from_slice(slot);
        efi.extend_from_slice(b"...more");
        efi
    }

    #[test]
    fn enroll_config_writes_the_hash_after_the_marker() {
        let mut efi = efi_with(&[b'0'; 128]);
        let before = efi.clone();
        enroll_config(&mut efi, b"timeout: 0\n").unwrap();
        let start = 12 + CONFIG_B2SUM_SIGNATURE.len();
        assert_eq!(
            &efi[start..start + 128],
            util::blake2b_hex(b"timeout: 0\n").as_bytes()
        );
        assert_eq!(efi[..start], before[..start]);
        assert_eq!(efi[start + 128..], before[start + 128..]);
        // Enrolling again (a test that edits the config) replaces it.
        enroll_config(&mut efi, b"other").unwrap();
        assert_eq!(
            &efi[start..start + 128],
            util::blake2b_hex(b"other").as_bytes()
        );
    }

    #[test]
    fn enroll_config_refuses_unexpected_executables() {
        let mut none = b"no marker here".to_vec();
        assert!(enroll_config(&mut none, b"c").is_err());
        let mut two = efi_with(&[b'0'; 128]);
        two.extend(efi_with(&[b'0'; 128]));
        assert!(enroll_config(&mut two, b"c").is_err());
        let mut short = efi_with(&[b'0'; 100]);
        short.truncate(12 + CONFIG_B2SUM_SIGNATURE.len() + 100);
        assert!(enroll_config(&mut short, b"c").is_err());
        let mut not_hex = efi_with(&[b'z'; 128]);
        assert!(enroll_config(&mut not_hex, b"c").is_err());
    }

    use super::*;

    #[test]
    fn fixtures_are_checked_against_their_hash() {
        let root = util::workspace_root();
        // The committed fixture matches its recorded hash.
        assert!(load_fixture(&root, &TEST_FIXTURES[0]).is_ok());
        // A file that does not match is refused.
        let dir = root.join("target").join("fixture-test");
        util::write(&dir.join("bin"), b"not the binary").unwrap();
        // ...under the real fixture's recorded hash.
        let recorded = util::read(&root.join(TEST_FIXTURES[0].hash_file)).unwrap();
        util::write(&dir.join("bin.sha256"), &recorded).unwrap();
        let tampered = TestFixture {
            path: "test/x",
            file: "target/fixture-test/bin",
            hash_file: "target/fixture-test/bin.sha256",
            stdout: None,
            host_via: None,
        };
        assert!(load_fixture(&root, &tampered).is_err());
    }

    #[test]
    fn conf_pins_both_files_and_only_tests_on_request() {
        let conf = limine_conf(b"kernel", b"initramfs", BootMode::Normal);
        let kernel_hash = util::blake2b_hex(b"kernel");
        let initramfs_hash = util::blake2b_hex(b"initramfs");
        assert_eq!(kernel_hash.len(), 128);
        assert!(conf.contains(&format!("path: boot():/boot/keel-kernel#{kernel_hash}\n")));
        assert!(conf.contains(&format!(
            "module_path: boot():/boot/initramfs.cpio#{initramfs_hash}\n"
        )));
        assert!(conf.contains("hash_mismatch_panic: yes\n"));
        assert!(!conf.contains("cmdline"));

        let conf = limine_conf(b"kernel", b"initramfs", BootMode::Test(0, None));
        assert!(conf.contains("    cmdline: test=0\n"));
        let conf = limine_conf(b"k", b"i", BootMode::Test(1, Some("double_fault")));
        assert!(conf.contains("    cmdline: test=1 scenario=double_fault\n"));
    }
}
