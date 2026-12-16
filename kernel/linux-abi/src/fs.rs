//! The root filesystem (P1-T12): the initramfs unpacked into a tmpfs, plus
//! `/dev`. Built once at boot; guarded by one lock.

use alloc::sync::Arc;
use alloc::vec::Vec;

use keel_core::cpio;
use keel_core::errno::Errno;
use keel_core::vfs::{Device, Fs, Ino, ROOT};
use keel_hal::sync::IrqMutex;
use keel_hal::{boot, console, random};

/// Cap on file data written to the tmpfs after boot. The boot image's
/// files are not counted (ADR 0052); the cap grows by their size.
/// Compartments' quotas are reserved from it (ADR 0050).
pub const TMPFS_LIMIT: usize = 256 << 20;

static FS: IrqMutex<Option<Fs>> = IrqMutex::new(None);

/// Bytes of file data in the tmpfs and its node count (reports).
pub fn usage() -> (usize, usize) {
    FS.lock().as_ref().map_or((0, 0), Fs::usage)
}

/// Whether the kernel may allocate a `bytes`-byte file buffer now: only if
/// that leaves the frames user page faults may not take (the reserve,
/// `memory::user_reserve`) untouched. One page more covers the heap's own
/// bookkeeping. The admission check runs once per system call; this runs
/// before every buffer, so one large write cannot take the reserve either
/// (third Phase 1 audit, C3; ADR 0011).
fn may_allocate(bytes: usize) -> bool {
    let pages = bytes.div_ceil(4096) + 1;
    keel_hal::memory::free_frames() > keel_hal::memory::user_reserve().saturating_add(pages)
}

/// What `init` found.
#[derive(Clone, Copy, Debug)]
pub struct Report {
    pub archive_bytes: usize,
    pub members: usize,
    /// Members that were neither files nor directories (not supported).
    pub skipped: usize,
    /// Application images under [`APPS`] made launch-only (ADR 0062).
    pub images: usize,
}

/// Where application images live (ADR 0054): each directory directly
/// beneath it is one, which only keel-launch runs, in a compartment of its
/// own (C5, P4-S2, ADR 0062); the manifests are the files beside them.
pub const APPS: &[u8] = b"/apps";

/// Why the root filesystem could not be built.
#[derive(Clone, Copy, Debug)]
pub enum InitError {
    /// No boot module named `initramfs.cpio`.
    NoInitramfs,
    /// The archive is malformed.
    Archive(cpio::CpioError),
    /// Unpacking failed (bad names, too large).
    Unpack(Errno),
}

impl core::fmt::Display for InitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            InitError::NoInitramfs => write!(f, "no initramfs.cpio boot module"),
            InitError::Archive(error) => write!(f, "malformed initramfs ({error:?})"),
            InitError::Unpack(errno) => write!(f, "unpacking failed ({errno:?})"),
        }
    }
}

/// The device nodes in `/dev`. Only these exist; `/dev/mem`, `/dev/kmem`
/// and `/dev/port` cannot be created (SR-9).
const DEVICES: [(&[u8], Device); 6] = [
    (b"console", Device::Console),
    (b"null", Device::Null),
    (b"zero", Device::Zero),
    (b"urandom", Device::Urandom),
    (b"ptmx", Device::Ptmx),
    (b"tty", Device::Tty),
];

/// Builds the tree from the initramfs boot module and adds `/dev`.
pub fn init() -> Result<Report, InitError> {
    let module = boot::modules()
        .find(|m| m.path.ends_with("/initramfs.cpio"))
        .ok_or(InitError::NoInitramfs)?;
    let entries = cpio::parse(module.data).map_err(InitError::Archive)?;
    let mut fs = Fs::new(TMPFS_LIMIT);
    fs.set_allocation_check(may_allocate);
    fs.set_clock(now);
    // A freed file's shared pages go with it (ADR 0021, 0022).
    fs.set_free_hook(node_freed);
    // The boot image is outside the caps (ADR 0052): TMPFS_LIMIT and
    // NODE_LIMIT are what is left for files written after boot.
    let skipped = fs.unpack_image(ROOT, &entries).map_err(InitError::Unpack)?;
    let dev = match fs.lookup(ROOT, ROOT, b"/dev") {
        Ok(dev) => dev,
        Err(_) => fs
            .create_dir(ROOT, b"dev", 0o755)
            .map_err(InitError::Unpack)?,
    };
    for (name, device) in DEVICES {
        // A node of the same name from the archive is refused (EEXIST).
        fs.create_device(dev, name, device)
            .map_err(InitError::Unpack)?;
    }
    // /dev/pts, where the pty slaves appear (devpts, mounted there on
    // Linux: its root is mode 0755).
    fs.create_dir(dev, b"pts", 0o755)
        .map_err(InitError::Unpack)?;
    // /tmp, as on Linux (the Filesystem Hierarchy Standard 3.0, section
    // 3.18: "/tmp : Temporary files"); Wine keeps its server directory
    // under it. Mode 1777 (world-writable and sticky), as Linux
    // distributions create it.
    if fs.lookup(ROOT, ROOT, b"/tmp").is_err() {
        fs.create_dir(ROOT, b"tmp", 0o1777)
            .map_err(InitError::Unpack)?;
    }
    // Every application image, before any user program runs: frozen,
    // and its files usable only from a compartment's private tree, so no
    // application (Wine) runs in the init compartment (C5, ADR 0062).
    let mut images = 0;
    if let Ok(apps) = fs.lookup(ROOT, ROOT, APPS) {
        for (_, image) in fs.entries(apps).map_err(InitError::Unpack)? {
            if fs.kind(image).map_err(InitError::Unpack)? == keel_core::vfs::Kind::Directory {
                fs.mark_launch_only(image).map_err(InitError::Unpack)?;
                images += 1;
            }
        }
    }
    *FS.lock() = Some(fs);
    Ok(Report {
        archive_bytes: module.data.len(),
        members: entries.len(),
        skipped,
        images,
    })
}

/// Timestamps: the realtime clock, which counts from the epoch as if the
/// machine booted at 1970-01-01 until Keel reads a real-time clock (as
/// clock_gettime's CLOCK_REALTIME).
fn now() -> keel_core::vfs::Timespec {
    let nanos = keel_hal::time::monotonic_nanos();
    keel_core::vfs::Timespec {
        sec: (nanos / 1_000_000_000) as i64,
        nsec: (nanos % 1_000_000_000) as u32,
    }
}

/// A node is gone: its shared pages go, and if it was a tree's root, the
/// tree's tmpfs reservation (Phase 3 audit 3, H2).
fn node_freed(ino: Ino) {
    keel_hal::vm::shared_forget(ino);
    crate::compartment::tree_freed(ino);
}

/// The VM's object hook (ADR 0022): an address space that starts mapping
/// a file pins it, and one that stops releases it, so a mapped file
/// outlives its last name and descriptor, as Linux's `vm_file` reference
/// keeps it.
///
/// When an address space stops mapping a file, the file's cached pages
/// that no address space maps any more are written back into it and freed
/// (`write_back`), before the file is unpinned (which may free it). Phase
/// 3 audit 2, G7, did this only when the last address space anywhere
/// stopped; until then pages another space had stopped mapping stayed
/// cached, charged to no compartment (review 3, finding 2).
pub fn object_mapped(object: u64, mapped: bool) {
    {
        let mut counts = MAPPED.lock();
        let n = counts.entry(object).or_insert(0);
        if mapped {
            *n += 1;
        } else {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&object);
            }
        }
    }
    if !mapped {
        write_back(object, 0, u64::MAX);
    }
    let _ = with(|fs| {
        if mapped {
            fs.pin(object);
        } else {
            fs.unpin(object);
        }
        Ok(())
    });
}

/// The VM's release hook (review 3, finding 2): an address space may have
/// stopped mapping `object`'s pages in `[from, to)` while still mapping
/// the file. Those pages no address space maps leave the cache.
pub fn object_released(object: u64, from: u64, to: u64) {
    write_back(object, from, to);
}

/// Writes the cached pages of `object` at file offsets `[from, to)` that
/// no address space maps back into the file, and frees them
/// (`shared_write_back_range`). Pages still mapped stay: each address
/// space that maps one is charged for it.
fn write_back(object: u64, from: u64, to: u64) {
    // The VM names a file by its inode number.
    let ino: keel_core::vfs::Ino = object;
    {
        keel_hal::vm::shared_write_back_range(object, from, to, |offset, page| {
            // Under the filesystem's lock: the page leaves the cache and
            // its bytes reach the file in one step (Phase 3 audit 3, H1),
            // or it goes back into the cache if they cannot (audit 4, J1).
            let _ = with(|fs| {
                let Some(bytes) = page.take() else {
                    return Ok(());
                };
                // The bytes within the file, written only where they
                // changed (a frozen image's file never does).
                let written = (|| {
                    let size = fs.stat(ino)?.size;
                    if offset >= size {
                        return Ok(());
                    }
                    let n = (size - offset).min(bytes.len() as u64) as usize;
                    let mut now = [0u8; 4096];
                    let read = fs.read(ino, offset, &mut now[..n])?;
                    if read != n || now[..n] != bytes[..n] {
                        fs.write_as(ino, offset, &bytes[..n], None)?;
                    }
                    Ok::<(), Errno>(())
                })();
                if written.is_err() {
                    page.put_back();
                }
                Ok(())
            });
        });
    }
}

/// How many address spaces map each file (by `Backing::object`).
static MAPPED: IrqMutex<alloc::collections::BTreeMap<u64, usize>> =
    IrqMutex::new(alloc::collections::BTreeMap::new());

/// Runs `f` on the filesystem. Fails with ENOENT before `init`.
pub fn with<R>(f: impl FnOnce(&mut Fs) -> Result<R, Errno>) -> Result<R, Errno> {
    match FS.lock().as_mut() {
        Some(fs) => f(fs),
        None => Err(Errno::ENOENT),
    }
}

/// The contents of the regular file at `path`, as a snapshot that later
/// writes do not change.
pub fn read_file(path: &[u8]) -> Result<Arc<Vec<u8>>, Errno> {
    with(|fs| {
        let ino = fs.lookup(ROOT, ROOT, path)?;
        fs.contents(ino)
    })
}

/// Reads from a device that is not a terminal (terminals are read through
/// their open file's `tty`: EIO here).
pub fn device_read(device: Device, buf: &mut [u8]) -> Result<usize, Errno> {
    Ok(match device {
        Device::Null => 0,
        Device::Console | Device::Ptmx | Device::Pts(_) | Device::Tty => {
            return Err(Errno::EIO);
        }
        Device::Zero => {
            buf.fill(0);
            buf.len()
        }
        Device::Urandom => {
            // The kernel generator (hal::random: BLAKE2s pool, ChaCha20).
            random::fill(buf);
            buf.len()
        }
    })
}

/// Writes to a device; returns the bytes consumed.
pub fn device_write(device: Device, data: &[u8]) -> usize {
    if device.is_tty() {
        // Terminals are written through their open file's `tty`; this is
        // the kernel's own path to the screen.
        console::write_user_bytes(data);
    }
    // null, zero and urandom discard writes, as on Linux.
    data.len()
}

/// The inode at `path` from the root, for tests and the loader.
pub fn lookup(path: &[u8]) -> Result<Ino, Errno> {
    with(|fs| fs.lookup(ROOT, ROOT, path))
}
