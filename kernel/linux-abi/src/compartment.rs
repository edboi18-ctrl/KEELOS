//! Compartments in the running kernel (P3-S1; ADR 0014): the system
//! compartment the kernel's own programs run in, and creation of confined
//! ones. The object and its accounting are `keel_core::compartment`.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use keel_core::compartment::{Compartment, Limits, TmpfsShares};
use keel_core::errno::Errno;
use keel_core::vfs::{Kind, ROOT};
use keel_hal::sync::IrqMutex;

/// The system compartment: root `/`, no limits beyond the kernel's own.
/// Programs the kernel starts at boot run here. Created on first use.
static SYSTEM: IrqMutex<Option<Arc<Compartment>>> = IrqMutex::new(None);

/// What the system tree keeps of the tmpfs: compartments' quotas reserve
/// at most the rest (Phase 3 audit 2, G6).
pub const SYSTEM_TMPFS_BYTES: usize = 32 << 20;
pub const SYSTEM_TMPFS_NODES: usize = 4096;

/// The tmpfs compartments' quotas reserve, each while it lives.
static TMPFS_SHARES: IrqMutex<Option<Arc<TmpfsShares>>> = IrqMutex::new(None);

fn tmpfs_shares() -> Arc<TmpfsShares> {
    TMPFS_SHARES
        .lock()
        .get_or_insert_with(|| {
            Arc::new(TmpfsShares::new(
                crate::fs::TMPFS_LIMIT - SYSTEM_TMPFS_BYTES,
                keel_core::vfs::NODE_LIMIT - SYSTEM_TMPFS_NODES,
            ))
        })
        .clone()
}

/// Bytes and nodes of the shared tmpfs compartments' quotas have
/// reserved (tests).
pub fn tmpfs_reserved() -> (usize, usize) {
    let shares = tmpfs_shares();
    (shares.bytes.used(), shares.nodes.used())
}

/// Compartment IDs; the system compartment is 0.
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

pub fn system() -> Arc<Compartment> {
    SYSTEM
        .lock()
        .get_or_insert_with(|| Arc::new(Compartment::new(0, ROOT, Limits::UNLIMITED)))
        .clone()
}

/// A new compartment whose processes see the directory at `root` (a path
/// from the filesystem root) as `/`. ENOTDIR if it is not a directory;
/// ENOSPC if its tmpfs quota does not fit in what other compartments'
/// quotas leave of the shared tmpfs (Phase 3 audit 2, G6); EAGAIN once
/// compartment IDs are used up.
pub fn create(root: &[u8], limits: Limits) -> Result<Arc<Compartment>, Errno> {
    create_at(crate::fs::lookup(root)?, limits)
}

/// As [`create`], with the root a directory node (the native interface
/// passes a directory handle's, ADR 0040).
pub fn create_at(root: keel_core::vfs::Ino, limits: Limits) -> Result<Arc<Compartment>, Errno> {
    if crate::fs::with(|fs| fs.kind(root))? != Kind::Directory {
        return Err(Errno::ENOTDIR);
    }
    // What ended compartments' sockets still hold goes first (ADR 0048).
    crate::socket::purge_ended();
    let share = tmpfs_shares().reserve(&limits).ok_or(Errno::ENOSPC)?;
    let id = NEXT_ID
        .try_update(Ordering::AcqRel, Ordering::Acquire, |id| id.checked_add(1))
        .map_err(|_| Errno::EAGAIN)?;
    // SR-11 (ADR 0045): every creation is in the audit log, with who made
    // it: the calling process, or the kernel for its own tests.
    crate::audit::record(keel_core::audit::Event::Created {
        compartment: id,
        by: crate::audit::actor(crate::process::current().as_ref()),
        profile: limits.profile.name,
        processes: limits.processes,
    });
    Ok(Arc::new(Compartment::new(id, root, limits).holding(share)))
}
