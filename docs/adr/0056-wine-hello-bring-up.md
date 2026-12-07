# ADR 0056: `wine cmd /c echo hello` on Keel

Status: accepted (owner, 2026-12-07: "Go with the fixture, then start
P4-T6"; "Go with option A, then keep going on P4-T6"; on the driver
host, "Disable driver services (Recommended)"; Phase 4, P4-T6). Builds
on ADR 0054 (Wine's compartment root and environment), ADR 0055
(wineserver alone), ADR 0016 and ADR 0021 (file mappings), and SR-12
(W^X).

## Context

- **P4-T6:** run `wine cmd /c echo hello`, a full Wine client: the
  `wine` loader starts the server, `wineboot` and `services.exe` start,
  `cmd` prints `hello`, and everything ends.
- **Bring-up found six problems.** Each is below with what was decided.
  Wine 11.0's sources were read at the pinned tag; line numbers are
  that tag's.

## Decision

### 1. `libgcc_s.so.1` in Wine's root

- `ntdll.so` needs it (`readelf -d`), so `wine` cannot start without it.
- It is Alpine 3.24's `libgcc` 15.2.0-r5, the package the Wine build
  pins (`wine/build/packages.lock`), vendored as a test fixture with its
  licences and the GPL-3.0 section 6(d) source directions
  (`fixtures/libgcc/README.md`). `xtask` checks its SHA-256 and puts it
  at `/usr/lib/libgcc_s.so.1` in `/apps/wine`, on musl's default path.

### 2. Under TCG, phase 4 boots without SMAP (option A)

- **QEMU 8.2.2's TCG** (the CI's and this container's QEMU) reads the
  frame of an `iretq` to user mode with kernel privilege
  (`cpu_ldq_kernel_ra`, target/i386/tcg/seg_helper.c line 822, used by
  `helper_ret_protected`, lines 1919-1923). When that frame is on a
  user page, as for Wine's `NtContinue`-style returns through user
  stacks, SMAP makes it a page fault no real CPU raises. QEMU 9.1 fixed
  it (`x86_mmu_index_pl`, which takes the privilege of the access).
- **Phase 4 test boots under TCG pass `-cpu max,smap=off`**
  (`RunOptions::tcg_without_smap`). KVM boots, the release and the other
  phases keep SMAP. SMAP is still tested by phases 0 to 3.

### 3. The prefix template is not updated on every launch

- `wineboot` updates the prefix when `.update-timestamp` differs from
  `wine.inf`'s mtime (`update_wineprefix`, programs/wineboot/wineboot.c
  line 1638, which calls `update_timestamp`, lines 121-160). The image's files
  have other mtimes, so each launch re-ran the whole update (minutes
  under TCG, and every DLL copied up into the compartment's layer).
- **`xtask` writes `disable`** into the template's `.update-timestamp`,
  which `update_timestamp` reads as "never update" (line 137). The
  template is already what `wineboot --init` made with this Wine
  (ADR 0053).

### 4. No network services

- `NDIS` and `nsiproxy` start automatically (`Start`=2 in `system.reg`).
  They need `AF_NETLINK`, and the spec has no network before Phase 7.
- **`xtask` sets their `Start` to 4** (disabled) in the template's
  `system.reg` (`build::disable_services`), and fails the build if
  either key or value is missing.

### 5. No driver host drivers (W^X)

- **`ntoskrnl.exe` makes its pool with `HeapCreate(HEAP_CREATE_ENABLE_EXECUTE)`**
  (dlls/ntoskrnl.exe/ntoskrnl.c line 4698), which needs memory both
  writable and executable. SR-12 refuses that, so `ntoskrnl_heap` is
  NULL and the first `ExAllocatePool2` (`HeapAlloc( ntoskrnl_heap, ...)`,
  line 2220) crashes the driver
  host (`winedevice.exe`, running `winebus.sys`).
- **The owner chose to turn the drivers off** rather than allow W+X.
  Root PnP drivers start whatever their `Start` value says
  (programs/services/services.c lines 429-432: a root PnP service starts
  along with the boot, system and automatic ones), so the registry
  cannot do it.
- **Every Wine manifest sets
  `WINEDLLOVERRIDES=winebus.sys,winehid.sys,winebth.sys,wineusb.sys=d`**
  (`wine::ENV`): a value with neither `n` nor `b` leaves the module
  disabled (`parse_load_order`, dlls/ntdll/unix/loadorder.c line 134),
  and a module is looked up by its basename (lines 413-424). No console program needs them.

### 6. Private file pages are the file's page until written

- **Wine maps read-only section views `MAP_PRIVATE`**
  (dlls/ntdll/unix/virtual.c, `map_file_into_view`, lines 2354-2355:
  "changes to the file are not guaranteed to be visible in read-only
  MAP_PRIVATE mappings, but they are on Linux so we take advantage of
  it"), including the
  server's session object, which the server keeps changing through its
  own shared mapping. On Linux such a page *is* the page cache's page
  until the process writes to it.
- **Keel copied the file's page at the first touch** (ADR 0016), so a
  client that touched the session page before the server updated it kept
  the old bytes. In one bring-up run (with the `winstation` channel on)
  a client logged "Session object id doesn't match expected id 10" 161
  times (`find_shared_session_object`) and the run never ended. It
  depends on timing: once the prefix update and the driver host were
  gone, `wine.hello` also passed with this fix reverted, so `sharemap`,
  not `wine.hello`, is its regression test.
- **A not-present page of a private file mapping now maps the file's
  cached frame read-only** (`FaultAction::PrivateCached`; `hal::vm`
  `map_file_page`, shared with `MAP_SHARED`). A write fault then copies
  it (`CopyOnWrite`), and a write fault on a page not yet present reads
  the file into a new frame (`FromFile`), as before. The frame is
  charged once, like a shared mapping's.
- This is Linux's behaviour, which mmap(2) allows ("It is unspecified
  whether changes made to the file after the mmap() call are visible in
  the mapped region"); ADR 0016's "Pages are read when first touched"
  and ADR 0021's note on private pages are amended.

## Evidence

- Boot test `wine.hello` (phase 4): keel-launch runs
  `/apps/wine-hello.toml`; every Wine process ends, keel-launch returns
  0, and the ephemeral root is gone. `xtask` requires the serial line
  `hello` (Wine's console wraps it in cursor codes, which the kernel
  shows as U+FFFD and `as_shown` drops).
- `sharemap` checks 32-38 (Linux and Keel): a read-only private viewer
  sees later stores through a shared mapping and `write(2)`; a writable
  private mapping sees them until it writes, then keeps its own bytes.
- Mutations:
  - private file pages copied at the first touch again (the old rule):
    `sharemap` fails at check 34 (phase 3); `wine.hello` still passes,
    as above;
  - `cmd /c echo bye`: `wine.hello` passes and xtask fails (`expected
    line "hello" not on serial`);
  - `cmd /c exit 3`: `wine.hello` fails, keel-launch returning
    `(3, None)`.
- Bring-up runs (QEMU 8.2.2 TCG) before the last of these fixes did not
  end within the experiment's two-minute wait; with all of them, Wine
  ends and keel-launch returns 0 (the test allows four minutes).
- Host tests: `vm::tests::private_file_pages_map_the_files_page_until_written`,
  `build::tests::disable_services_sets_only_their_start`,
  `qemu::tests::shown_lines_drop_neutralised_terminal_codes`.

## Not yet covered

- **System calls Wine calls that Keel lacks** (ENOSYS, each tolerated so
  far): `uname`, `sched_yield`, `sched_getaffinity`,
  `sched_setaffinity`, `sysinfo`, `getrusage`, `clock_getres`,
  `membarrier`, `prlimit64` and `setpriority`. All but `setpriority`
  are on the spec's list; `uname` is likely why Wine cannot read the
  computer name.
- **Drivers:** no HID, USB or Bluetooth until W+X for `ntoskrnl.exe`'s
  pool is decided.
- **SMAP under TCG** depends on QEMU 9.1 or later for phase 4.
