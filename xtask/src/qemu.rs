//! Running the boot tree in QEMU: `cargo xtask run` and `cargo xtask test`
//! (P0-T6).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::build::{self, BootMode};
use crate::util::{self, Result};

/// QEMU exit status for a passing run: the kernel writes 0x10 to the
/// isa-debug-exit port and QEMU exits with `(0x10 << 1) | 1`
/// (QEMU `hw/misc/debugexit.c`).
const EXIT_SUCCESS: i32 = 33;

/// A phase with in-guest tests.
pub struct Phase {
    pub number: u32,
    /// Whether the phase's acceptance tests are all implemented. Only then
    /// must the run print the `KEEL P<n> OK` marker.
    pub complete: bool,
    /// Extra boots, each testing one behaviour that ends the kernel.
    pub scenarios: &'static [&'static str],
    /// Lines the main boot's serial log must contain (output of user
    /// programs, which the kernel cannot see itself), compared after
    /// dropping terminal codes (`as_shown`).
    pub expect_lines: &'static [&'static str],
    /// Text some line of the main boot's serial log must start with (the
    /// kernel's own fault log lines end with variable text).
    pub expect_prefixes: &'static [&'static str],
}

/// Every phase with tests. `cargo xtask test` runs them all, so work on an
/// unfinished phase is regression-tested in CI as it lands.
pub const PHASES: &[Phase] = &[
    Phase {
        number: 0,
        complete: true,
        scenarios: &[],
        expect_lines: &[],
        expect_prefixes: &[],
    },
    Phase {
        number: 1,
        complete: true,
        scenarios: &[
            "double_fault",
            "write_kernel_text",
            "execute_data",
            "stack_overflow",
            "smap",
            "fault_in_panic",
        ],
        // Phase 1 acceptance item 1: the musl fixture's output reaches
        // serial (it runs as PID 1; the kernel checks PID and status).
        // Item 2: the Rust std program's line, identical to its Linux run.
        expect_lines: &[
            "Hello from musl on Keel",
            "heap64: 67108864 bytes in 16384 pages, checksum 0x7f282b735ac8d3f2",
        ],
        expect_prefixes: &["user fault: #PF page fault at 0x400000 (error 0x4, address 0x0)"],
    },
    Phase {
        number: 2,
        complete: true,
        scenarios: &[],
        // Acceptance P2: the exact line hello.exe writes, through peldr.
        expect_lines: &["Hello from a Windows executable on Keel"],
        expect_prefixes: &[],
    },
    Phase {
        number: 3,
        complete: false,
        // BusyBox's test suite, in a boot of its own (ADR 0034).
        // and the conformance programs, each in a compartment, whose
        // output must match Linux's (ADR 0039).
        scenarios: &[crate::build::BUSYBOX_SUITE, crate::conformance::SCENARIO],
        // P3-T2 and P3-T7: the dynamically linked musl programs' lines.
        expect_lines: &[
            "Hello from dynamically linked musl on Keel",
            "Hello from a musl shared library on Keel (count 3)",
            "threads: 4 workers, counter 40000, results 100, thread-local values kept",
            "signals: 24 checks passed",
            // Acceptance P3 item 2.
            "acceptance2: 4 threads took signals on their own alternate stacks; sum 10028 from a forked child over a Unix socket",
        ],
        expect_prefixes: &[],
    },
    // Phase 4 (Wine console bring-up): the image carries the built Wine
    // (P4-T3); the kernel checks it arrived intact and runs wineserver
    // (P4-T5), whose debug output (-d1) starts with this line,
    // `wine cmd /c echo hello` (P4-T6), whose output is `hello`, and
    // hello-crt.exe (P4-T7), which prints a line per check, the Phase 2
    // hello.exe under Wine (P4-T8), seh.exe's checks (P4-T9), pipes.exe's
    // child read through a pipe, and the hostile program's (P4-S4, P4-S5).
    Phase {
        number: 4,
        complete: false,
        scenarios: &[],
        expect_lines: &[
            "hello",
            "hello-crt: printf 42 ok",
            "hello-crt: malloc ok",
            "hello-crt: file ok",
            "hello-crt: thread ok",
            "hello-crt: all passed",
            "Hello from a Windows executable on Keel",
            "seh: write fault caught 1 code 0xc0000005 kind 1 address 0x10",
            "seh: read fault caught 1 code 0xc0000005 kind 0 address 0x20",
            "seh: finally ran 1, caught 1",
            "seh: divide by zero caught 1 code 0xc0000094",
            "cxx: caught 1, destructor ran 1",
            "seh: all passed",
            // The acceptance test of a child read through a pipe: the
            // lines Wine on Linux prints for it (fixtures/pipes).
            "pipes: child started",
            "pipes: read: child: hello from the child process",
            "pipes: read: child: second line",
            "pipes: read: child: third line",
            "pipes: read: child: stdin said ping",
            "pipes: read: child: sending 100000 bytes",
            "pipes: block of 100000 bytes, all as sent",
            "pipes: child exit code 7",
            "pipes: all passed",
            // P4-S4 and P4-S5: hostile.exe writes these with a direct
            // write(2) to the console, past Wine's console.
            "hostile: neighbour: all checks passed",
            "hostile: escape: all checks passed",
            "hostile: twin: all checks passed",
        ],
        expect_prefixes: &["wineserver: starting (pid="],
    },
];

/// The escape suite's scenario, run only on request (ADR 0047).
pub const ESCAPE_SCENARIO: &str = "escape";

/// First line of the kernel's panic output (`keel-kernel/src/main.rs`).
const PANIC_BANNER: &str = "*** KEEL KERNEL PANIC ***";

/// Serial lines printed when a test run fails (spec section 15).
const TAIL_LINES: usize = 200;

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|candidate| candidate.is_file())
}

/// Locates `qemu-system-x86_64`: `KEEL_QEMU`, then PATH, then the default
/// install directory of the Windows installer.
fn find_qemu() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("KEEL_QEMU") {
        return Ok(path.into());
    }
    if let Some(path) = find_in_path(&["qemu-system-x86_64", "qemu-system-x86_64.exe"]) {
        return Ok(path);
    }
    let windows_default = Path::new(r"C:\Program Files\qemu\qemu-system-x86_64.exe");
    if windows_default.is_file() {
        return Ok(windows_default.to_path_buf());
    }
    Err(
        "qemu-system-x86_64 not found. Install QEMU and put it on PATH, \
         or set KEEL_QEMU to the full path of the executable."
            .into(),
    )
}

/// Locates the UEFI firmware code image: `KEEL_OVMF_CODE`, then the places
/// QEMU and common Linux distributions install it.
fn find_ovmf(qemu: &Path) -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("KEEL_OVMF_CODE") {
        return Ok(path.into());
    }
    let mut candidates = Vec::new();
    if let Some(dir) = qemu.parent() {
        // The Windows installer puts firmware in `share\` next to the
        // executable; Unix installs use `<prefix>/share/qemu/`.
        candidates.push(dir.join("share").join("edk2-x86_64-code.fd"));
        candidates.push(dir.join("../share/qemu/edk2-x86_64-code.fd"));
    }
    for path in [
        "/usr/share/OVMF/OVMF_CODE_4M.fd",     // Debian, Ubuntu
        "/usr/share/OVMF/OVMF_CODE.fd",        // older Debian, Ubuntu
        "/usr/share/edk2/ovmf/OVMF_CODE.fd",   // Fedora
        "/usr/share/edk2/x64/OVMF_CODE.4m.fd", // Arch
        "/usr/share/qemu/edk2-x86_64-code.fd",
    ] {
        candidates.push(PathBuf::from(path));
    }
    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| {
            "UEFI firmware (OVMF/edk2 code image) not found. \
             Set KEEL_OVMF_CODE to the path of edk2-x86_64-code.fd or OVMF_CODE.fd."
                .into()
        })
}

/// Options that differ between interactive and test runs.
#[derive(Clone)]
pub struct RunOptions {
    /// Hardware accelerator for `-accel` (for example `kvm` or `whpx`).
    pub accel: Option<String>,
    /// Start paused with a GDB stub on TCP port 1234.
    pub gdb: bool,
    /// Without an accelerator, give the emulated CPU no SMAP (ADR 0056):
    /// QEMU before 9.1 emulates a user-mode IRETQ's stack reads with
    /// kernel privilege, which SMAP refuses, and Wine returns to Windows
    /// code that way. Set for the phase 4 boots only.
    pub tcg_without_smap: bool,
}

/// The disk QEMU boots from.
enum BootDisk<'a> {
    /// A directory exposed as a virtual FAT drive (the `target/esp` tree).
    Directory(&'a Path),
    /// A raw disk image file. Opened with `snapshot=on`, so it is never
    /// modified.
    Image(&'a Path),
    /// A Linux kernel and initramfs, booted directly (`-kernel`,
    /// `-initrd`, `-append`; OVMF loads them through fw_cfg), with no disk:
    /// `cargo xtask perf`'s Linux guest (P4-T10).
    Kernel {
        kernel: &'a Path,
        initrd: &'a Path,
        append: &'a str,
    },
}

/// The QEMU command line from spec section 4, "QEMU baseline invocation".
/// Builds the QEMU command line. `results`: where the second serial port
/// (COM2, the kernel-only result channel) is written; without it there is
/// only COM1.
fn base_command(disk: BootDisk, options: &RunOptions, results: Option<&Path>) -> Result<Command> {
    let qemu = find_qemu()?;
    let ovmf = find_ovmf(&qemu)?;
    let root = util::workspace_root();
    let drive = match disk {
        BootDisk::Directory(esp) => {
            // A relative path keeps drive-letter colons out of the `fat:` spec.
            let esp = esp.strip_prefix(&root).unwrap_or(esp);
            // Read-only, so neither the firmware (which saves NvVars to
            // the ESP) nor a QEMU killed mid-write can change the build
            // output. QEMU's emulated SATA disk refuses read-only media,
            // so the tree is attached as a virtio disk, which OVMF boots.
            format!(
                "if=virtio,format=raw,readonly=on,file=fat:{}",
                esp.display()
            )
        }
        BootDisk::Image(image) => format!("format=raw,snapshot=on,file={}", image.display()),
        BootDisk::Kernel { .. } => String::new(),
    };

    let mut command = Command::new(qemu);
    command.current_dir(&root);
    command.args(["-machine", "q35", "-m", "4G", "-smp", "1"]);
    match &options.accel {
        // `-cpu host` needs an accelerator; `max` is the TCG equivalent.
        Some(accel) => command.args(["-accel", accel, "-cpu", "host"]),
        // QEMU 8.2.2 (Ubuntu 24.04's, here and on CI runners) emulates
        // IRETQ with the kernel's MMU index whatever the privilege level
        // (target/i386/tcg/seg_helper.c, `helper_ret_protected`: POPQ_RA is
        // cpu_ldq_kernel_ra, lines 822 and 1919-1923), so with SMAP a
        // user-mode IRETQ faults on its own stack (error code: present,
        // read, supervisor). QEMU 9.1 reads it at the current privilege
        // level (`x86_mmu_index_pl(env, cpl)`). Hardware, and so KVM, is
        // not affected, and keeps SMAP.
        None if options.tcg_without_smap => command.args(["-cpu", "max,smap=off"]),
        None => command.args(["-cpu", "max"]),
    };
    command.arg("-drive").arg(format!(
        "if=pflash,format=raw,readonly=on,file={}",
        ovmf.display()
    ));
    match disk {
        BootDisk::Kernel {
            kernel,
            initrd,
            append,
        } => {
            command.arg("-kernel").arg(kernel);
            command.arg("-initrd").arg(initrd);
            command.args(["-append", append]);
        }
        _ => {
            command.arg("-drive").arg(drive);
        }
    }
    command.args(["-serial", "stdio"]);
    // The second -serial is COM2 (0x2F8): result lines only the kernel can
    // write (Phase 2 audit, item 3).
    if let Some(results) = results {
        command
            .arg("-serial")
            .arg(format!("file:{}", results.display()));
    }
    command.arg("-no-reboot");
    command.args(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]);
    if options.gdb {
        command.args(["-s", "-S"]);
    }
    Ok(command)
}

/// `cargo xtask run`: build, then boot interactively with serial on stdio.
pub fn run(options: &RunOptions, trace: Option<&'static str>) -> Result<()> {
    let esp = build::build(trace.map_or(BootMode::Normal, BootMode::Traced))?;
    let mut command = base_command(BootDisk::Directory(&esp), options, None)?;
    command.arg("-no-shutdown");
    if options.gdb {
        println!("xtask: QEMU is paused. Attach with:");
        println!(
            "  gdb target/x86_64-unknown-none/release/keel-kernel -ex \"target remote :1234\""
        );
    }
    let status = command.status()?;
    println!("xtask: QEMU exited with {status}");
    Ok(())
}

/// What a test run's serial log says.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TestReport {
    pub passed: Vec<String>,
    pub failed: Vec<String>,
    /// `(passed, failed)` from the `TEST SUMMARY` line.
    pub summary: Option<(u32, u32)>,
    pub panicked: bool,
}

/// Parses the in-guest runner's fixed-format lines (spec section 15):
/// `TEST <name> PASS|FAIL <detail>` and
/// `TEST SUMMARY passed=<n> failed=<m>`. Everything else is ignored.
pub fn parse_report<'a>(lines: impl IntoIterator<Item = &'a str>) -> TestReport {
    let mut report = TestReport::default();
    for line in lines {
        let line = line.trim_end();
        if line.contains(PANIC_BANNER) {
            report.panicked = true;
        }
        let Some(rest) = line.strip_prefix("TEST ") else {
            continue;
        };
        let mut words = rest.split(' ');
        match (words.next(), words.next()) {
            (Some("SUMMARY"), Some(passed)) => {
                let failed = words.next();
                let number =
                    |field: Option<&str>, key: &str| field?.strip_prefix(key)?.parse::<u32>().ok();
                if let (Some(p), Some(f)) =
                    (number(Some(passed), "passed="), number(failed, "failed="))
                {
                    report.summary = Some((p, f));
                }
            }
            (Some(name), Some("PASS")) => report.passed.push(name.to_string()),
            (Some(name), Some("FAIL")) => {
                report
                    .failed
                    .push(line["TEST ".len()..].replacen(&format!("{name} FAIL"), name, 1))
            }
            _ => {}
        }
    }
    report
}

/// Decides whether a phase passed. Test results, the summary and the
/// marker are read from `results` (COM2), which only the kernel writes;
/// `console` (COM1, shared with program output) can only make a run fail,
/// through a panic banner. A forged `TEST ... PASS` printed by a program
/// counts for nothing (Phase 2 audit, item 3).
pub fn verdict(
    marker: Option<&str>,
    results: &[String],
    console: &[String],
    exit_code: Option<i32>,
) -> std::result::Result<(), String> {
    let lines = results;
    let report = parse_report(lines.iter().map(String::as_str));
    if report.panicked || console.iter().any(|line| line.contains(PANIC_BANNER)) {
        return Err("the kernel panicked".into());
    }
    if !report.failed.is_empty() {
        return Err(format!("failed tests: {}", report.failed.join("; ")));
    }
    let Some((passed, failed)) = report.summary else {
        return Err("no TEST SUMMARY line: the in-guest runner did not finish".into());
    };
    if failed != 0 || passed as usize != report.passed.len() || passed == 0 {
        return Err(format!(
            "summary (passed={passed} failed={failed}) does not match the {} PASS lines seen",
            report.passed.len()
        ));
    }
    if let Some(marker) = marker
        && !lines.iter().any(|line| line.trim_end() == marker)
    {
        return Err(format!(
            "acceptance marker \"{marker}\" not found on serial"
        ));
    }
    if exit_code != Some(EXIT_SUCCESS) {
        return Err(format!(
            "QEMU exit status {exit_code:?}, expected {EXIT_SUCCESS}"
        ));
    }
    Ok(())
}

/// Removes ANSI CSI escape sequences (`ESC [ parameters final-byte`,
/// ECMA-48 section 5.4) from a serial line. Firmware and Limine position
/// every character with them, which would otherwise hide their messages
/// from substring checks.
pub fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            // Parameter and intermediate bytes are 0x20..=0x3F; the
            // sequence ends at the first final byte, 0x40..=0x7E.
            for c in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&c) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A serial line as a person reads it, for `expect_lines`: the line as a
/// terminal would show it. The kernel shows a user program's ESC as U+FFFD
/// (`hal::console::UserText`), so a program's own terminal codes reach
/// serial as U+FFFD `[` ...; real ones are already gone (`strip_ansi`).
///
/// Wine's console host draws its screen buffer on a terminal rather than
/// passing text through (programs/conhost/conhost.c, Wine 11.0):
/// - each update is wrapped in `ESC[?25l` and `ESC[?25h` (hide and show
///   the cursor), so `hello` arrives as `\u{fffd}[?25lhello\u{fffd}[?25h`;
/// - where the rest of a line is blank it writes `ESC[K` (erase to the end
///   of the line, `update_output`, line 396) instead of trailing spaces,
///   and moves over a space to the next character with `ESC[<n>C`,
///   `ESC[<n>D` or a backspace (`set_tty_cursor`, lines 232-234), so a
///   space is often never written as one.
///
/// So the codes that move the cursor along the line are applied (ECMA-48:
/// CUF `C` and CUB `D`, default 1; EL `K` with parameter 0, the default,
/// erases from the cursor to the end of the line; also carriage return and
/// backspace), the others are dropped, and the cells passed over read as
/// spaces.
fn as_shown(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut cells: Vec<char> = Vec::new();
    let mut x = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if (c == '\u{1b}' || c == '\u{fffd}') && chars.get(i + 1) == Some(&'[') {
            // Parameter and intermediate bytes 0x20..=0x3F, then the final
            // byte; a sequence cut off at the end of the line is dropped.
            let start = i + 2;
            let mut end = start;
            while end < chars.len() && ('\u{20}'..='\u{3f}').contains(&chars[end]) {
                end += 1;
            }
            let Some(&last) = chars.get(end) else { break };
            let params: String = chars[start..end].iter().collect();
            let count = params.parse::<usize>().ok().filter(|&n| n > 0).unwrap_or(1);
            match last {
                'C' => x += count,
                'D' => x = x.saturating_sub(count),
                'K' if params.is_empty() || params == "0" => cells.truncate(x),
                _ => {}
            }
            i = end + 1;
            continue;
        }
        match c {
            '\r' => x = 0,
            '\u{8}' => x = x.saturating_sub(1),
            _ => {
                if cells.len() < x {
                    cells.resize(x, ' ');
                }
                if x < cells.len() {
                    cells[x] = c;
                } else {
                    cells.push(c);
                }
                x += 1;
            }
        }
        i += 1;
    }
    cells.into_iter().collect::<String>().trim_end().to_string()
}

/// Serial output as the reader thread reports it.
enum SerialEvent {
    /// A complete line (or the last, unterminated one at end of output).
    Line(String),
    /// The current line so far; more may follow.
    Partial(String),
}

/// What a headless boot produced.
struct Capture {
    /// COM1: firmware, bootloader, kernel log and program output.
    lines: Vec<String>,
    /// COM2: the kernel's result lines, which programs cannot write.
    results: Vec<String>,
    exit_code: Option<i32>,
    timed_out: bool,
}

/// Boots `esp` headless and collects serial lines until QEMU exits, the
/// timeout expires, or `stop` returns true for a line. QEMU is always
/// killed before this returns, so nothing is left running.
fn boot_headless(
    disk: BootDisk,
    options: &RunOptions,
    timeout: Duration,
    stop: impl Fn(&str) -> bool,
) -> Result<Capture> {
    // COM2's file, unique per boot (several boots may run in one process).
    static BOOTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let results_file = util::workspace_root()
        .join("target")
        .join("test-logs")
        .join("results")
        .join(format!(
            "{}-{}.txt",
            std::process::id(),
            BOOTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
    util::write(&results_file, b"")?;
    let mut command = base_command(disk, options, Some(&results_file))?;
    // A monitor on a free localhost port, used only if the boot hangs, to
    // record where the CPU is (TCP rather than a Unix socket so it works
    // on Windows too).
    let monitor_port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .ok();
    command.args(["-display", "none", "-monitor"]);
    match monitor_port {
        Some(port) => command.arg(format!("tcp:127.0.0.1:{port},server,nowait")),
        None => command.arg("none"),
    };
    command.stdin(Stdio::null()).stdout(Stdio::piped());

    let mut child = command.spawn()?;
    let stdout = child.stdout.take().expect("stdout was piped");
    // The reader sends each finished line, and also a snapshot of the
    // unfinished line after every read. Firmware and Limine can print a
    // message and then wait for a key without ever ending the line, and
    // the stop predicate must still see it.
    let (sender, receiver) = mpsc::channel::<SerialEvent>();
    let reader = std::thread::spawn(move || {
        let mut stdout = stdout;
        let mut pending = Vec::new();
        let mut chunk = [0u8; 4096];
        let clean = |bytes: &[u8]| {
            strip_ansi(&String::from_utf8_lossy(bytes))
                .trim_end()
                .to_string()
        };
        loop {
            let read = match stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            pending.extend_from_slice(&chunk[..read]);
            while let Some(end) = pending.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = pending.drain(..=end).collect();
                if sender.send(SerialEvent::Line(clean(&line))).is_err() {
                    return;
                }
            }
            if !pending.is_empty() && sender.send(SerialEvent::Partial(clean(&pending))).is_err() {
                return;
            }
        }
        if !pending.is_empty() {
            let _ = sender.send(SerialEvent::Line(clean(&pending)));
        }
    });

    let deadline = Instant::now() + timeout;
    let mut capture = Capture {
        lines: Vec::new(),
        results: Vec::new(),
        exit_code: None,
        timed_out: false,
    };
    let mut stopped = false;
    loop {
        while let Ok(event) = receiver.try_recv() {
            match event {
                SerialEvent::Line(line) => {
                    stopped |= stop(&line);
                    capture.lines.push(line);
                }
                SerialEvent::Partial(text) => stopped |= stop(&text),
            }
        }
        if stopped {
            break;
        }
        if let Some(status) = child.try_wait()? {
            capture.exit_code = status.code();
            break;
        }
        if Instant::now() >= deadline {
            capture.timed_out = true;
            if let Some(port) = monitor_port {
                capture.lines.extend(monitor_snapshot(port));
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // A hang is a failure, and a stopped run is finished: either way make
    // sure QEMU is gone. Killing an already-exited child is harmless.
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    // After the kill the reader hits end-of-file and sends what was left
    // of an unfinished line as a final `Line`.
    capture
        .lines
        .extend(receiver.try_iter().filter_map(|event| match event {
            SerialEvent::Line(line) => Some(line),
            SerialEvent::Partial(_) => None,
        }));
    // QEMU has stopped: COM2's file is complete.
    let results = std::fs::read(&results_file).unwrap_or_default();
    capture.results = String::from_utf8_lossy(&results)
        .lines()
        .map(|line| strip_ansi(line).trim_end().to_string())
        .collect();
    let _ = std::fs::remove_file(&results_file);
    Ok(capture)
}

/// Asks a hung QEMU's monitor for the CPU registers (RIP locates the
/// hang; subtract the kernel base from the boot log, since KASLR moves
/// it). Lines come back prefixed with `qemu-monitor: `.
fn monitor_snapshot(port: u16) -> Vec<String> {
    use std::io::Write;
    let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return vec!["qemu-monitor: could not connect".to_string()];
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut text = Vec::new();
    for command in ["info registers\n"] {
        let _ = stream.write_all(command.as_bytes());
        std::thread::sleep(Duration::from_millis(300));
        let mut chunk = [0u8; 8192];
        while let Ok(n) = stream.read(&mut chunk) {
            if n == 0 {
                break;
            }
            text.extend_from_slice(&chunk[..n]);
        }
    }
    strip_ansi(&String::from_utf8_lossy(&text))
        .lines()
        .map(|l| format!("qemu-monitor: {}", l.trim_end()))
        .collect()
}

fn print_tail(lines: &[String]) {
    let start = lines.len().saturating_sub(TAIL_LINES);
    // A failed test's own lines may be far above the tail; CI keeps only
    // this output, so print them first.
    let details = failure_details(&lines[..start]);
    if !details.is_empty() {
        println!("xtask: failed tests above the tail, with their details:");
        for line in &details {
            println!("  | {line}");
        }
    }
    println!("xtask: last {} serial lines:", lines.len() - start);
    for line in &lines[start..] {
        println!("  | {line}");
    }
}

/// Each `TEST <name> FAIL ...` line in `lines`, with the indented detail
/// lines the self-test prints right after it (at most
/// `DETAIL_LINES_PER_FAILURE` of them).
fn failure_details(lines: &[String]) -> Vec<String> {
    const DETAIL_LINES_PER_FAILURE: usize = 20;
    let mut out = Vec::new();
    let mut taking = 0;
    for line in lines {
        let is_fail = line
            .strip_prefix("TEST ")
            .and_then(|rest| rest.split(' ').nth(1))
            == Some("FAIL");
        if is_fail {
            out.push(line.clone());
            taking = DETAIL_LINES_PER_FAILURE;
        } else if taking > 0 && line.starts_with("  ") {
            out.push(line.clone());
            taking -= 1;
        } else {
            taking = 0;
        }
    }
    out
}

/// Boots one phase's self-tests, or one of its scenarios, headless and
/// judges the result.
/// The most file bytes a test boot puts on QEMU's virtual FAT drive
/// (`fat:`). That drive's geometry is fixed at 1024 cylinders, 16 heads and
/// 63 sectors of 512 bytes, 504 MiB in all (QEMU 8.2.2 `block/vvfat.c`,
/// `vvfat_open`, lines 1196-1203, whatever the FAT type), and the FAT, the
/// directories and cluster rounding need room too: 448 MiB leaves 56 MiB
/// for them. A larger tree (the phase 4 image with Wine and its prefix,
/// about 565 MB) boots from a disk image instead.
const VVFAT_PAYLOAD_MAX: usize = 448 << 20;

fn tree_payload(tree: &build::BootTree) -> usize {
    tree.files.iter().map(|(_, data)| data.len()).sum()
}

/// Writes `tree` as a raw disk image, the release's layout
/// (`dist::disk_image`: GPT, one FAT32 system partition), to
/// `target/test-disk.img`, and removes `target/esp` so that a stale tree
/// is not mistaken for this one and the disk is not held twice.
fn write_test_disk(tree: &build::BootTree) -> Result<std::path::PathBuf> {
    let target = util::workspace_root().join("target");
    let esp = target.join("esp");
    if esp.exists() {
        std::fs::remove_dir_all(&esp)?;
    }
    let path = target.join("test-disk.img");
    util::write(&path, &crate::dist::disk_image(tree)?)?;
    println!(
        "xtask: boot files ({} MiB) over the virtual FAT drive's room; disk image written to {}",
        tree_payload(tree) >> 20,
        path.display()
    );
    Ok(path)
}

/// Boots a Linux kernel and initramfs headless with the options test
/// boots use (`base_command`), until QEMU exits or `timeout`, and returns
/// the serial lines (P4-T10).
pub fn boot_linux(
    kernel: &Path,
    initrd: &Path,
    append: &str,
    options: &RunOptions,
    timeout: Duration,
) -> Result<Vec<String>> {
    let capture = boot_headless(
        BootDisk::Kernel {
            kernel,
            initrd,
            append,
        },
        options,
        timeout,
        |_| false,
    )?;
    if capture.timed_out {
        return Err(format!("the Linux guest timed out after {} s", timeout.as_secs()).into());
    }
    Ok(capture.lines)
}

/// The phase that has this number.
pub fn phase(number: u32) -> Result<&'static Phase> {
    PHASES
        .iter()
        .find(|p| p.number == number)
        .ok_or_else(|| format!("no phase {number}").into())
}

pub fn test_boot(
    phase: &Phase,
    scenario: Option<&'static str>,
    options: &RunOptions,
    timeout: Duration,
) -> Result<Option<String>> {
    let number = phase.number;
    match scenario {
        None => println!("xtask: ---- phase {number} ----"),
        Some(name) => println!("xtask: ---- phase {number}, scenario {name} ----"),
    }
    let tree = build::build_tree(BootMode::Test(number, scenario))?;
    // Wine's boots (ADR 0056): see `tcg_without_smap`.
    let options = &RunOptions {
        tcg_without_smap: number == 4,
        ..options.clone()
    };
    let disk_path;
    let disk = if tree_payload(&tree) <= VVFAT_PAYLOAD_MAX {
        disk_path = build::write_esp(&tree)?;
        BootDisk::Directory(&disk_path)
    } else {
        disk_path = write_test_disk(&tree)?;
        BootDisk::Image(&disk_path)
    };
    let capture = boot_headless(disk, options, timeout, |_| false)?;
    // Keep every boot's full serial log, so a failure can be examined
    // afterwards however the console output was filtered.
    let log_dir = util::workspace_root().join("target").join("test-logs");
    let log_name = format!("phase{number}-{}.log", scenario.unwrap_or("main"));
    let mut text = capture.lines.join("\n");
    text.push('\n');
    util::write(&log_dir.join(&log_name), text.as_bytes())?;
    // Scenarios end in a deliberate fault, so only the main boot of a
    // complete phase prints the acceptance marker.
    let marker = (phase.complete && scenario.is_none()).then(|| format!("KEEL P{number} OK"));
    let result = if capture.timed_out {
        Err(format!("timed out after {} s", timeout.as_secs()))
    } else {
        verdict(
            marker.as_deref(),
            &capture.results,
            &capture.lines,
            capture.exit_code,
        )
        .and_then(|()| {
            match phase
                .expect_lines
                .iter()
                // Only the main boot runs user programs; scenarios end early.
                .filter(|_| scenario.is_none())
                .find(|want| !capture.lines.iter().any(|l| as_shown(l) == **want))
            {
                Some(missing) => Err(format!("expected line \"{missing}\" not on serial")),
                None => match phase
                    .expect_prefixes
                    .iter()
                    .filter(|_| scenario.is_none())
                    .find(|want| !capture.lines.iter().any(|l| l.starts_with(**want)))
                {
                    Some(missing) => Err(format!("no serial line starts with \"{missing}\"")),
                    None => Ok(()),
                },
            }
        })
    };
    match result {
        Ok(()) => {
            // The test results, and on the main boot of each phase the
            // CPU vulnerability report (P1-S4), so CI logs show it.
            let report = |l: &&String| {
                scenario.is_none() && (l.starts_with("cpu: ") || l.starts_with("vuln: "))
            };
            // Results from COM2 only: a program's forged line is not shown
            // as one.
            for line in capture.lines.iter().filter(report) {
                println!("  {line}");
            }
            for line in capture.results.iter().filter(|l| l.starts_with("TEST ")) {
                println!("  {line}");
            }
            // Phase 2 audit, item 3: `user/tests/forger` printed result-like
            // lines. They must be on COM1 (it ran) and absent from COM2.
            if number == 1 && scenario.is_none() {
                let forged =
                    |lines: &[String]| lines.iter().any(|l| l.contains("TEST forged.result PASS"));
                if !forged(&capture.lines) || forged(&capture.results) {
                    return Err(format!(
                        "phase {number}: results.channel_isolated FAILED: forged lines on COM1: {}, on COM2: {}",
                        forged(&capture.lines),
                        forged(&capture.results)
                    )
                    .into());
                }
                println!(
                    "  TEST results.channel_isolated PASS a program's forged result lines reached the console but not the result channel"
                );
            }
            // The conformance boot: each program's outcome against Linux's.
            if scenario == Some(crate::conformance::SCENARIO) {
                let (lines, all) = crate::conformance::compare(&capture.results)?;
                for line in &lines {
                    println!("  {line}");
                }
                if !all {
                    return Err(format!(
                        "phase {number}: conformance FAILED: {} of {} programs differ from Linux",
                        lines.iter().filter(|l| l.contains(" FAIL ")).count(),
                        lines.len()
                    )
                    .into());
                }
            }
            // Where this boot put the kernel and the direct map (KASLR).
            let layout = capture
                .results
                .iter()
                .filter(|l| {
                    l.starts_with("boot: kernel at virt")
                        || l.starts_with("boot: HHDM offset")
                        || l.starts_with("boot: regions")
                })
                .cloned()
                .collect::<Vec<_>>()
                .join("; ");
            Ok(Some(layout))
        }
        Err(reason) => {
            print_tail(&capture.lines);
            Err(format!("phase {number} FAILED: {reason}").into())
        }
    }
}

/// `cargo xtask fuzz`: boots the system-call fuzzer (Phase 1 security
/// acceptance item 6) for `minutes`, from `seed`. Passes when the kernel
/// reports the session passed: no panic, no hung fuzz process, and QEMU
/// exited cleanly. The full serial log goes to `target/test-logs/fuzz.log`;
/// each run's seed is in it, so a failure can be replayed.
pub fn fuzz(minutes: u64, seed: u64, options: &RunOptions) -> Result<()> {
    println!("xtask: ---- system-call fuzzing: {minutes} min, seed {seed} ----");
    let esp = build::build(BootMode::Fuzz { minutes, seed })?;
    // The last run may end up to 10 minutes after the deadline (the
    // kernel's FUZZ_RUN_LIMIT_MS), and boot and setup take well under five
    // minutes even without hardware acceleration.
    let timeout = Duration::from_secs(minutes * 60 + 600 + 300);
    let capture = boot_headless(BootDisk::Directory(&esp), options, timeout, |_| false)?;
    let mut text = capture.lines.join("\n");
    text.push('\n');
    let log = util::workspace_root()
        .join("target")
        .join("test-logs")
        .join("fuzz.log");
    util::write(&log, text.as_bytes())?;
    let result = if capture.timed_out {
        Err(format!("timed out after {} s", timeout.as_secs()))
    } else {
        verdict(None, &capture.results, &capture.lines, capture.exit_code)
    };
    match result {
        Ok(()) => {
            for line in capture
                .lines
                .iter()
                .filter(|l| l.starts_with("TEST ") || l.starts_with("fuzz: "))
            {
                println!("  {line}");
            }
            println!("xtask: fuzzing PASSED (log: {})", log.display());
            Ok(())
        }
        Err(reason) => {
            print_tail(&capture.lines);
            Err(format!("fuzzing FAILED: {reason} (log: {})", log.display()).into())
        }
    }
}

/// `cargo xtask stress`: boots the fork, thread and signal stress test
/// (Phase 3 acceptance item 4) for `minutes`, from `seed`. Passes when
/// the kernel reports the session passed (no failed check, every frame
/// outside the kernel heap back) and QEMU exited cleanly with no panic.
/// The full serial log goes to `target/test-logs/stress.log`.
pub fn stress(minutes: u64, seed: u64, options: &RunOptions) -> Result<()> {
    println!("xtask: ---- fork, thread and signal stress: {minutes} min, seed {seed} ----");
    let esp = build::build(BootMode::Stress { minutes, seed })?;
    // The program may run 10 minutes past its time before the kernel
    // calls it hung (STRESS_GRACE_S); boot takes well under five.
    let timeout = Duration::from_secs(minutes * 60 + 600 + 300);
    let capture = boot_headless(BootDisk::Directory(&esp), options, timeout, |_| false)?;
    let mut text = capture.lines.join("\n");
    text.push('\n');
    let log = util::workspace_root()
        .join("target")
        .join("test-logs")
        .join("stress.log");
    util::write(&log, text.as_bytes())?;
    let result = if capture.timed_out {
        Err(format!("timed out after {} s", timeout.as_secs()))
    } else {
        verdict(None, &capture.results, &capture.lines, capture.exit_code)
    };
    match result {
        Ok(()) => {
            for line in capture
                .lines
                .iter()
                .filter(|l| l.starts_with("TEST ") || l.starts_with("stress: "))
            {
                println!("  {line}");
            }
            println!("xtask: stress PASSED (log: {})", log.display());
            Ok(())
        }
        Err(reason) => {
            print_tail(&capture.lines);
            Err(format!("stress FAILED: {reason} (log: {})", log.display()).into())
        }
    }
}

/// Text Limine prints when a file does not match its pinned hash
/// (Limine 12.9.6, `common/lib/uri.c`, `uri_hash_mismatch`).
const LIMINE_HASH_PANIC: &str = "does not match";
/// Limine v12.9.6 `common/lib/config.c`, `init_config`.
const LIMINE_CONFIG_PANIC: &str = "CHECKSUM MISMATCH FOR CONFIG FILE";

/// Judges a boot of a tampered image: it passes only if Limine reported
/// `expected` in a panic and the kernel never produced a line of output.
pub fn tamper_verdict(lines: &[String], expected: &str) -> std::result::Result<(), String> {
    if lines.iter().any(|line| line.starts_with("Keel ")) {
        return Err("the kernel booted from a tampered image".into());
    }
    if !lines
        .iter()
        .any(|line| line.contains("PANIC") && line.contains(expected))
    {
        return Err(format!("Limine did not report \"{expected}\""));
    }
    Ok(())
}

/// SR-27 negative test: flip one byte of the kernel, the initramfs, then
/// the config (whose hash is enrolled in the EFI executable, audit
/// finding 2), and check that the bootloader refuses each image.
fn test_tampered_boot(options: &RunOptions, timeout: Duration) -> Result<()> {
    let tree = build::build_tree(BootMode::Test(0, None))?;
    // Make Limine report its panics on the serial port, which is the only
    // output this headless test can read, and enrol that config: this is
    // a legitimate edit, made before any tampering. (A config mismatch is
    // reported before the config is read, through the firmware console,
    // which OVMF also sends to serial.)
    let file = |name: &str| {
        tree.files
            .iter()
            .find(|(path, _)| *path == name)
            .map(|(_, d)| d.clone())
    };
    let conf = String::from_utf8(file(build::CONFIG_PATH).ok_or("no config in the tree")?)?
        .replacen("timeout: 0\n", "timeout: 0\nserial: yes\n", 1)
        .into_bytes();
    let mut efi = file(build::EFI_PATH).ok_or("no EFI executable in the tree")?;
    build::enroll_config(&mut efi, &conf)?;
    for (name, target, expected) in [
        ("sr27.tamper.kernel", build::KERNEL_PATH, LIMINE_HASH_PANIC),
        (
            "sr27.tamper.initramfs",
            build::INITRAMFS_PATH,
            LIMINE_HASH_PANIC,
        ),
        (
            "sr27.tamper.config",
            build::CONFIG_PATH,
            LIMINE_CONFIG_PANIC,
        ),
    ] {
        let esp = util::workspace_root().join("target").join("esp-tampered");
        if esp.exists() {
            std::fs::remove_dir_all(&esp)?;
        }
        for (path, data) in &tree.files {
            let mut data = match *path {
                build::CONFIG_PATH => conf.clone(),
                build::EFI_PATH => efi.clone(),
                _ => data.clone(),
            };
            if *path == target {
                let middle = data.len() / 2;
                data[middle] ^= 0x01;
            }
            util::write(&esp.join(path), &data)?;
        }
        let capture = boot_headless(BootDisk::Directory(&esp), options, timeout, |line| {
            line.contains(expected) || line.starts_with("Keel ")
        })?;
        match tamper_verdict(&capture.lines, expected) {
            Ok(()) => println!("  TEST {name} PASS bootloader refused the altered file"),
            Err(reason) => {
                print_tail(&capture.lines);
                return Err(format!("TEST {name} FAIL {reason}").into());
            }
        }
    }
    Ok(())
}

/// Strings only the code gated by the `selftest` and `debug-tracing`
/// features holds (SR-21, ADR 0043): each must be in a test kernel, so it
/// still names gated code, and none may be in a release kernel.
pub const GATED_MARKERS: [&str; 3] = [
    "TEST SUMMARY passed=",
    "trace: on (",
    "trace: sched: thread",
];

/// The command-line words the SR-21 boot gives the release kernel: every
/// test and trace option.
const RELEASE_IGNORES: &str =
    "test=3 scenario=conformance fuzz=1 stress=1 seed=5 trace=syscalls,sched trace.pid=1";

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

/// SR-21's check of the binaries: the markers in `test`, none in
/// `release`.
pub fn gating_verdict(release: &[u8], test: &[u8]) -> std::result::Result<(), String> {
    for marker in GATED_MARKERS {
        if !contains(test, marker) {
            return Err(format!(
                "the test kernel lacks {marker:?}: the marker no longer names gated code"
            ));
        }
        if contains(release, marker) {
            return Err(format!("the release kernel contains {marker:?}"));
        }
    }
    Ok(())
}

/// SR-21's check of a release boot given `words`: it reaches the shell,
/// says each word is ignored, and runs no test, traces nothing and prints
/// no kernel address.
pub fn release_boot_verdict(lines: &[String], words: &str) -> std::result::Result<(), String> {
    if !lines
        .iter()
        .any(|l| l.starts_with("keel-init: starting /bin/keel-shell"))
    {
        return Err("the release kernel did not reach the shell".into());
    }
    for word in words.split_ascii_whitespace() {
        let said = format!("boot: {word} ignored: ");
        if !lines.iter().any(|l| l.starts_with(&said)) {
            return Err(format!("no line says {word} was ignored"));
        }
    }
    if let Some(line) = lines.iter().find(|l| {
        l.starts_with("TEST ")
            || l.starts_with("trace:")
            || l.starts_with("boot: HHDM offset")
            || l.starts_with("boot: kernel at virt")
            || l.starts_with("boot: regions heap")
    }) {
        return Err(format!("the release kernel acted on an option: {line:?}"));
    }
    Ok(())
}

/// SR-21 (P3-S9, ADR 0043): a release kernel has no self-tests and no
/// tracing. Its binary holds none of the gated code's strings, and booted
/// with every test and trace option on its command line it ignores each,
/// saying so, and boots to the shell.
fn test_release_gating(options: &RunOptions, timeout: Duration) -> Result<()> {
    let root = util::workspace_root();
    let tree = build::build_tree(BootMode::ReleaseWith(RELEASE_IGNORES))?;
    let release = tree
        .files
        .iter()
        .find(|(path, _)| *path == build::KERNEL_PATH)
        .map(|(_, data)| data.clone())
        .ok_or("no kernel in the tree")?;
    let test = util::read(&build::build_kernel(
        &root,
        BootMode::Test(3, None).kernel_features(),
    )?)?;
    match gating_verdict(&release, &test) {
        Ok(()) => println!(
            "  TEST sr21.release_kernel PASS the release kernel holds none of the self-tests' or tracing's code ({} markers checked, each present in a test kernel)",
            GATED_MARKERS.len()
        ),
        Err(reason) => return Err(format!("TEST sr21.release_kernel FAIL {reason}").into()),
    }
    let esp = root.join("target").join("esp-release-with");
    if esp.exists() {
        std::fs::remove_dir_all(&esp)?;
    }
    for (path, data) in &tree.files {
        util::write(&esp.join(path), data)?;
    }
    let capture = boot_headless(BootDisk::Directory(&esp), options, timeout, |line| {
        line.starts_with("keel-init: starting /bin/keel-shell") || line.contains(PANIC_BANNER)
    })?;
    match release_boot_verdict(&capture.lines, RELEASE_IGNORES) {
        Ok(()) => println!(
            "  TEST sr21.release_ignores_options PASS booted with every test and trace option, the release kernel ignores each, says so, and boots to the shell"
        ),
        Err(reason) => {
            print_tail(&capture.lines);
            return Err(format!("TEST sr21.release_ignores_options FAIL {reason}").into());
        }
    }
    Ok(())
}

/// Boots a raw disk image headless and succeeds once a serial line starts
/// with `marker`. Fails on a kernel panic, on QEMU exiting first, or after
/// the default timeout.
pub fn boot_image_until(image: &Path, options: &RunOptions, marker: &str) -> Result<()> {
    if !image.is_file() {
        return Err(format!("{} is not a file", image.display()).into());
    }
    let image = image.canonicalize()?;
    let timeout = Duration::from_secs(180);
    let capture = boot_headless(BootDisk::Image(&image), options, timeout, |line| {
        line.starts_with(marker) || line.contains(PANIC_BANNER)
    })?;
    let reached = capture.lines.iter().any(|line| line.starts_with(marker));
    let panicked = capture.lines.iter().any(|line| line.contains(PANIC_BANNER));
    if reached && !panicked {
        for line in capture.lines.iter().filter(|l| l.starts_with("boot: ")) {
            println!("  {line}");
        }
        println!("xtask: image booted: \"{marker}\" seen on serial");
        Ok(())
    } else {
        print_tail(&capture.lines);
        Err(format!("image did not reach \"{marker}\"").into())
    }
}

/// `cargo xtask test [--phase N]`.
/// Runs the `user/tests` programs natively when the host is x86-64 Linux,
/// so each one is checked against the real Linux ABI as well as against
/// Keel (spec section 4, `user/tests`). Elsewhere (Windows) the step is
/// skipped and says so; CI runs it on Linux.
fn test_user_programs_on_host() -> Result<()> {
    if !(cfg!(target_os = "linux") && cfg!(target_arch = "x86_64")) {
        println!("xtask: user programs on the host: SKIPPED (needs x86-64 Linux; CI runs it)");
        return Ok(());
    }
    println!("xtask: ---- user programs on the host (Linux) ----");
    let binaries = build::build_user_tests(&util::workspace_root())?;
    let peldr = build::TEST_PROGRAMS
        .iter()
        .zip(&binaries)
        .find(|(program, _)| program.binary == "peldr")
        .map(|(_, binary)| binary.clone())
        .ok_or("peldr is not among the test programs")?;
    for (program, binary) in build::TEST_PROGRAMS
        .iter()
        .zip(binaries)
        .filter(|(program, _)| program.host)
    {
        let mut child = Command::new(&binary)
            .args(program.args)
            .env_clear()
            .envs(program.env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            std::io::Write::write_all(&mut stdin, program.stdin)?;
            // Dropping stdin closes the pipe: the program sees end of file.
        }
        let output = child.wait_with_output()?;
        let name = format!("host.{}", program.binary);
        if output.status.success() {
            println!("  TEST {name} PASS runs to exit 0 under Linux");
        } else {
            return Err(format!(
                "{name} failed under Linux ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into());
        }
    }
    let root = util::workspace_root();
    // Phase 2: each Windows executable through peldr, at its preferred base
    // and relocated, must print exactly its line and exit 0.
    for fixture in build::PE_FIXTURES {
        let data = build::load_fixture(&root, fixture)?;
        let path = root.join("target").join("fixtures").join(fixture.path);
        util::write(&path, &data)?;
        for (mode, extra) in [("", None), (".relocated", Some("--relocate"))] {
            let output = Command::new(&peldr)
                .args(extra)
                .arg(&path)
                .env_clear()
                .stdin(Stdio::null())
                .output()?;
            let name = format!(
                "host.peldr.{}{mode}",
                fixture.path.rsplit('/').next().unwrap_or(fixture.path)
            );
            if output.status.success()
                && Some(output.stdout.as_slice()) == fixture.stdout.map(str::as_bytes)
            {
                println!("  TEST {name} PASS peldr runs it under Linux: exact line, exit 0");
            } else {
                return Err(format!(
                    "{name} failed under Linux ({}): stdout {:?}, stderr {:?}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr).trim()
                )
                .into());
            }
        }
    }
    // Copies of every fixture under target/fixtures (the committed files
    // may lack the executable bit: they were committed from Windows).
    let copy = |fixture: &build::TestFixture| -> Result<std::path::PathBuf> {
        let data = build::load_fixture(&root, fixture)?;
        let path = root.join("target").join("fixtures").join(fixture.path);
        util::write(&path, &data)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        }
        Ok(path)
    };
    for fixture in build::TEST_FIXTURES {
        let Some(stdout) = fixture.stdout else {
            continue;
        };
        let path = copy(fixture)?;
        let mut command = match fixture.host_via {
            Some(via) => {
                let interpreter = build::TEST_FIXTURES
                    .iter()
                    .find(|f| f.path == via)
                    .ok_or_else(|| format!("{}: no fixture {via}", fixture.path))?;
                // Every fixture library is copied, and the dynamic linker
                // is told where (it looks in /lib on Keel).
                for library in build::TEST_FIXTURES
                    .iter()
                    .filter(|f| f.stdout.is_none() && f.path.starts_with("lib/"))
                {
                    copy(library)?;
                }
                let mut command = Command::new(copy(interpreter)?);
                // Nothing from the developer's environment but this.
                command.env_clear().arg(&path).env(
                    "LD_LIBRARY_PATH",
                    root.join("target").join("fixtures").join("lib"),
                );
                command
            }
            None => {
                let mut command = Command::new(&path);
                command.env_clear();
                command
            }
        };
        let output = command.stdin(Stdio::null()).output()?;
        let name = format!(
            "host.{}",
            fixture.path.rsplit('/').next().unwrap_or(fixture.path)
        );
        if output.status.success() && output.stdout == stdout.as_bytes() {
            println!("  TEST {name} PASS prints the expected line under Linux");
        } else {
            return Err(format!(
                "{name} under Linux: {} printing {:?}",
                output.status,
                String::from_utf8_lossy(&output.stdout)
            )
            .into());
        }
    }
    for (program, binary) in build::STD_PROGRAMS
        .iter()
        .zip(build::build_std_tests(&root)?)
    {
        let output = Command::new(&binary)
            .env_clear()
            .stdin(Stdio::null())
            .output()?;
        let name = format!("host.{}", program.binary);
        if output.status.success() && output.stdout == program.stdout.as_bytes() {
            println!("  TEST {name} PASS prints the expected line under Linux");
        } else {
            return Err(format!(
                "{name} under Linux: {} printing {:?}",
                output.status,
                String::from_utf8_lossy(&output.stdout)
            )
            .into());
        }
    }
    Ok(())
}

/// SR-16 (P1-S5): across the boots of one phase, the kernel and the
/// direct map must not sit at the same addresses every time.
fn check_kaslr(layouts: &[Option<String>]) -> Result<()> {
    let seen: Vec<&String> = layouts.iter().flatten().filter(|l| !l.is_empty()).collect();
    let mut distinct = seen.clone();
    distinct.sort();
    distinct.dedup();
    if seen.len() >= 3 && distinct.len() >= 2 {
        println!(
            "  TEST kaslr.layout_varies PASS {} boots, {} distinct kernel/HHDM layouts",
            seen.len(),
            distinct.len()
        );
        regions_vary(&seen)
    } else {
        Err(format!(
            "kaslr.layout_varies: {} boots gave {} distinct layouts: {distinct:?}",
            seen.len(),
            distinct.len()
        )
        .into())
    }
}

/// Audit 2, A5: the heap, device and stack region bases must be printed
/// by every boot and differ between boots, independently of the kernel
/// image and direct map.
fn regions_vary(layouts: &[&String]) -> Result<()> {
    let regions: Vec<&str> = layouts
        .iter()
        .filter_map(|l| l.split("; ").find(|part| part.starts_with("boot: regions")))
        .collect();
    let mut distinct = regions.clone();
    distinct.sort();
    distinct.dedup();
    if regions.len() == layouts.len() && distinct.len() >= 2 {
        println!(
            "  TEST kaslr.regions_vary PASS {} boots, {} distinct heap/device/stack layouts",
            regions.len(),
            distinct.len()
        );
        Ok(())
    } else {
        Err(format!(
            "kaslr.regions_vary: {} of {} boots reported region bases, {} distinct: {distinct:?}",
            regions.len(),
            layouts.len(),
            distinct.len()
        )
        .into())
    }
}

/// The boot time limit for `cargo xtask test`: `--timeout` if given (it
/// then applies to every boot), otherwise the default, which some boots
/// raise (`main_timeout`, `scenario_timeout`).
#[derive(Clone, Copy, Debug)]
pub struct Timeout {
    pub default: Duration,
    pub explicit: Option<Duration>,
}

/// The main boot of phase 4 runs Wine several times (ADRs 0056-0058).
/// Under KVM in CI each run took about 67 s (CI run 47758165902, P4-T8:
/// three runs went over the 180 s default), so phase 4 gets 600 s unless
/// `--timeout` says otherwise. Each Wine run is also bounded by the
/// kernel (`wine_run`, 240 s), so a hang still ends with its diagnostics.
const WINE_PHASE_TIMEOUT: Duration = Duration::from_secs(600);

/// A phase's main boot time limit.
fn main_timeout(phase: u32, timeout: Timeout) -> Duration {
    match (timeout.explicit, phase) {
        (Some(explicit), _) => explicit,
        (None, 4) => timeout.default.max(WINE_PHASE_TIMEOUT),
        (None, _) => timeout.default,
    }
}

/// A scenario's boot timeout: the BusyBox suite runs about a thousand
/// tests, so it gets at least an hour (it takes minutes with KVM).
fn scenario_timeout(scenario: &str, timeout: Duration) -> Duration {
    if scenario == crate::build::BUSYBOX_SUITE || scenario == crate::conformance::SCENARIO {
        timeout.max(Duration::from_secs(3600))
    } else {
        timeout
    }
}

pub fn test(
    phase: Option<u32>,
    only_scenario: Option<&str>,
    options: &RunOptions,
    limits: Timeout,
) -> Result<()> {
    let timeout = limits.default;
    let selected: Vec<&Phase> = match phase {
        None => PHASES.iter().collect(),
        Some(n) => match PHASES.iter().find(|p| p.number == n) {
            Some(p) => vec![p],
            None => {
                let available: Vec<u32> = PHASES.iter().map(|p| p.number).collect();
                return Err(
                    format!("phase {n} has no tests yet (available: {available:?})").into(),
                );
            }
        },
    };
    if selected.iter().any(|p| p.number >= 1) {
        test_user_programs_on_host()?;
    }
    if let (Some("main"), [phase]) = (only_scenario, selected.as_slice()) {
        test_boot(phase, None, options, main_timeout(phase.number, limits))?;
        println!("xtask: phase {} main boot PASSED", phase.number);
        return Ok(());
    }
    // `--phase 3 --scenario release`: SR-21's checks of the release
    // kernel alone (ADR 0043).
    if let (Some("release"), [phase]) = (only_scenario, selected.as_slice())
        && phase.number == 3
    {
        test_release_gating(options, timeout)?;
        println!("xtask: phase 3 release checks PASSED");
        return Ok(());
    }
    // `--phase 3 --scenario escape`: the escape suite alone (ADR 0047),
    // for the nightly security workflow and for work on it. The main boot
    // runs it too, so a full run does not boot it again.
    if let (Some(ESCAPE_SCENARIO), [phase]) = (only_scenario, selected.as_slice())
        && phase.number == 3
    {
        // Five programs of at most 30 s each, as the kernel bounds them.
        let timeout = timeout.max(Duration::from_secs(600));
        test_boot(phase, Some(ESCAPE_SCENARIO), options, timeout)?;
        println!("xtask: phase 3 scenario {ESCAPE_SCENARIO} PASSED");
        return Ok(());
    }
    if let (Some(name), [phase]) = (only_scenario, selected.as_slice()) {
        let scenario = phase
            .scenarios
            .iter()
            .copied()
            .find(|s| *s == name)
            .ok_or_else(|| format!("phase {} has no scenario {name}", phase.number))?;
        let timeout = scenario_timeout(scenario, timeout);
        test_boot(phase, Some(scenario), options, timeout)?;
        println!("xtask: phase {} scenario {name} PASSED", phase.number);
        return Ok(());
    }
    for phase in selected {
        let mut layouts = Vec::new();
        layouts.push(test_boot(
            phase,
            None,
            options,
            main_timeout(phase.number, limits),
        )?);
        for &scenario in phase.scenarios {
            let timeout = scenario_timeout(scenario, timeout);
            layouts.push(test_boot(phase, Some(scenario), options, timeout)?);
        }
        // Phase 1 has the boots (main and six scenarios) to compare.
        if phase.number == 1 {
            check_kaslr(&layouts)?;
        }
        if phase.number == 0 {
            test_tampered_boot(options, timeout)?;
        }
        if phase.number == 3 {
            test_release_gating(options, timeout)?;
        }
        if phase.complete {
            println!("xtask: phase {} PASSED", phase.number);
        } else {
            println!(
                "xtask: phase {} tests PASSED (phase in progress; acceptance not yet complete)",
                phase.number
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_details_are_the_fail_lines_and_their_indented_details() {
        let lines: Vec<String> = [
            "TEST a PASS fine",
            "  not a detail of a failure",
            "TEST b FAIL broken",
            "  b: status 3",
            "  b: more",
            "other output",
            "  not b's any more",
            "TEST SUMMARY passed=1 failed=1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            failure_details(&lines),
            ["TEST b FAIL broken", "  b: status 3", "  b: more"]
        );
    }

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_string).collect()
    }

    const P0: Option<&str> = Some("KEEL P0 OK");

    #[test]
    fn in_progress_phases_need_no_marker() {
        let no_marker = GOOD.replace("KEEL P0 OK\n", "");
        assert_eq!(verdict(None, &lines(&no_marker), &[], Some(33)), Ok(()));
        assert!(verdict(None, &lines(&no_marker), &[], Some(35)).is_err());
    }

    const GOOD: &str = "Keel 0.0.0 booting\n\
        TEST boot.hhdm PASS HHDM offset is page-aligned\n\
        KEEL P0 OK\n\
        TEST fb.marker PASS framebuffer pixels show the marker\n\
        TEST SUMMARY passed=2 failed=0\n";

    #[test]
    fn accepts_a_clean_run() {
        assert_eq!(verdict(P0, &lines(GOOD), &[], Some(33)), Ok(()));
    }

    #[test]
    fn rejects_wrong_exit_status_or_missing_marker() {
        assert!(verdict(P0, &lines(GOOD), &[], Some(35)).is_err());
        assert!(verdict(P0, &lines(GOOD), &[], None).is_err());
        assert!(verdict(Some("KEEL P1 OK"), &lines(GOOD), &[], Some(33)).is_err());
        let no_marker = GOOD.replace("KEEL P0 OK\n", "");
        assert!(verdict(P0, &lines(&no_marker), &[], Some(33)).is_err());
        // The marker must be a whole line, not a substring of another one.
        let embedded = GOOD.replace("KEEL P0 OK\n", "not KEEL P0 OK really\n");
        assert!(verdict(P0, &lines(&embedded), &[], Some(33)).is_err());
    }

    #[test]
    fn rejects_failures_panics_and_inconsistent_summaries() {
        let failing = GOOD.replace("TEST boot.hhdm PASS", "TEST boot.hhdm FAIL");
        let error = verdict(P0, &lines(&failing), &[], Some(33)).unwrap_err();
        assert!(error.contains("boot.hhdm"), "{error}");

        let panicked = format!("{GOOD}*** KEEL KERNEL PANIC ***\n");
        assert!(verdict(P0, &lines(&panicked), &[], Some(33)).is_err());

        let no_summary = GOOD.replace("TEST SUMMARY passed=2 failed=0\n", "");
        assert!(verdict(P0, &lines(&no_summary), &[], Some(33)).is_err());

        // A summary claiming more passes than PASS lines were seen.
        let inflated = GOOD.replace("passed=2", "passed=3");
        assert!(verdict(P0, &lines(&inflated), &[], Some(33)).is_err());

        let empty = "KEEL P0 OK\nTEST SUMMARY passed=0 failed=0\n";
        assert!(verdict(P0, &lines(empty), &[], Some(33)).is_err());
    }

    /// Phase 2 audit, item 3: results count only from COM2.
    #[test]
    fn verdict_ignores_results_printed_on_the_console() {
        // Results only on COM1, as a program could print them: not a pass.
        assert!(verdict(P0, &[], &lines(GOOD), Some(33)).is_err());
        // Forged lines on COM1 beside the real ones on COM2 change nothing.
        let forged = lines("TEST forged PASS x\nTEST SUMMARY passed=99 failed=0\nKEEL P1 OK\n");
        assert_eq!(verdict(P0, &lines(GOOD), &forged, Some(33)), Ok(()));
        assert!(verdict(Some("KEEL P1 OK"), &lines(GOOD), &forged, Some(33)).is_err());
        // A panic banner on the console still fails the run.
        let panic = lines("*** KEEL KERNEL PANIC ***");
        assert!(verdict(P0, &lines(GOOD), &panic, Some(33)).is_err());
    }

    #[test]
    fn gating_needs_every_marker_in_the_test_kernel_and_none_in_release() {
        let test = GATED_MARKERS.join(" ").into_bytes();
        assert_eq!(gating_verdict(b"plain kernel", &test), Ok(()));
        assert!(
            gating_verdict(&test, &test)
                .unwrap_err()
                .contains("release kernel contains")
        );
        assert!(
            gating_verdict(b"plain", b"TEST SUMMARY passed=")
                .unwrap_err()
                .contains("lacks")
        );
    }

    #[test]
    fn a_release_boot_must_ignore_every_word_and_reach_the_shell() {
        let words = "test=3 trace=syscalls";
        let good = lines(
            "boot: test=3 ignored: no self-tests\nboot: trace=syscalls ignored: no tracing\nkeel-init: starting /bin/keel-shell",
        );
        assert_eq!(release_boot_verdict(&good, words), Ok(()));
        let silent = lines("boot: test=3 ignored: x\nkeel-init: starting /bin/keel-shell");
        assert!(
            release_boot_verdict(&silent, words)
                .unwrap_err()
                .contains("trace=syscalls")
        );
        let mut acted = good.clone();
        acted.push("TEST exec.x PASS".into());
        assert!(
            release_boot_verdict(&acted, words)
                .unwrap_err()
                .contains("acted")
        );
        let mut traced = good.clone();
        traced.push("trace: c0 pid 1 tid 3: write(1)".into());
        assert!(release_boot_verdict(&traced, words).is_err());
        assert!(
            release_boot_verdict(&good[..2], words)
                .unwrap_err()
                .contains("shell")
        );
    }

    #[test]
    fn tamper_verdict_needs_a_refusal_and_a_silent_kernel() {
        let refused = lines("limine: Loading...PANIC: Blake2b hash for URI `x` does not match!");
        assert_eq!(tamper_verdict(&refused, LIMINE_HASH_PANIC), Ok(()));
        assert!(tamper_verdict(&lines("limine: Loading executable"), LIMINE_HASH_PANIC).is_err());
        assert!(tamper_verdict(&[], LIMINE_HASH_PANIC).is_err());
        let booted = lines("PANIC: hash does not match\nKeel 0.0.0 booting");
        assert!(tamper_verdict(&booted, LIMINE_HASH_PANIC).is_err());
        // The config case needs its own message, not just any panic.
        let config = lines("PANIC: !!! CHECKSUM MISMATCH FOR CONFIG FILE !!!");
        assert_eq!(tamper_verdict(&config, LIMINE_CONFIG_PANIC), Ok(()));
        assert!(tamper_verdict(&refused, LIMINE_CONFIG_PANIC).is_err());
    }

    #[test]
    fn strips_cursor_positioning_sequences() {
        let raw = "\u{1b}[01;01HP\u{1b}[01;02HA\u{1b}[2J\u{1b}[=3hNIC";
        assert_eq!(strip_ansi(raw), "PANIC");
        assert_eq!(strip_ansi("plain [text]"), "plain [text]");
        assert_eq!(strip_ansi("cut off \u{1b}[12"), "cut off ");
    }

    #[test]
    fn phase_4_main_boot_gets_wine_time_unless_told_otherwise() {
        let default = Timeout {
            default: Duration::from_secs(180),
            explicit: None,
        };
        assert_eq!(main_timeout(4, default), Duration::from_secs(600));
        assert_eq!(main_timeout(3, default), Duration::from_secs(180));
        let given = Timeout {
            default: Duration::from_secs(90),
            explicit: Some(Duration::from_secs(90)),
        };
        assert_eq!(main_timeout(4, given), Duration::from_secs(90));
        assert_eq!(main_timeout(0, given), Duration::from_secs(90));
    }

    #[test]
    fn shown_lines_drop_neutralised_terminal_codes() {
        assert_eq!(as_shown("\u{fffd}[?25lhello\u{fffd}[?25h"), "hello");
        assert_eq!(as_shown("hello  "), "hello");
        // A lone U+FFFD (an invalid byte) stays: only `[` starts a code.
        assert_eq!(as_shown("a\u{fffd}b"), "a\u{fffd}b");
        // Wine's console drawing a space as erase-to-end and cursor-right
        // (as hello-crt's lines reached serial, one character per update).
        let drawn = "\u{fffd}[?25l:\u{fffd}[?25h\u{fffd}[?25l\u{fffd}[K\u{fffd}[1C\u{fffd}[?25h\u{fffd}[?25lm\u{fffd}[?25h";
        assert_eq!(as_shown(drawn), ": m");
        assert_eq!(as_shown("ab\u{fffd}[3Cc"), "ab   c");
        assert_eq!(as_shown("abc\u{8}X"), "abX");
        assert_eq!(as_shown("abcd\u{fffd}[2DX\u{fffd}[K"), "abX");
        assert_eq!(as_shown("abc\rX"), "Xbc");
        // A code cut off at the end of the line is dropped.
        assert_eq!(as_shown("ok\u{fffd}[1"), "ok");
    }

    #[test]
    fn parser_ignores_other_output() {
        let report = parse_report(["boot: TEST not a result", "TESTING", "TEST lonely"]);
        assert_eq!(report, TestReport::default());
    }
}
