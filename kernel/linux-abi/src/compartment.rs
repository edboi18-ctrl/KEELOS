//! Compartments in the running kernel (P3-S1; ADR 0014): the system
//! compartment the kernel's own programs run in, and creation of confined
//! ones. The object and its accounting are `keel_core::compartment`.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use keel_core::compartment::{Budget, Compartment, Limits, Quota, Share, TmpfsShares};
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

/// A tree's tmpfs quota and its reservation, kept for as long as the tree
/// exists, not as long as a compartment runs in it (Phase 3 audit 3, H2):
/// a private root (ADR 0046) keeps its files from one launch to the next,
/// and a fresh quota and reservation each launch let every launch add
/// another whole quota to the shared tmpfs. Every compartment over the
/// tree charges its files to this quota; a launch asking for other limits
/// resizes it (ENOSPC if the growth does not fit). Dropped when the tree's
/// root node is freed ([`tree_freed`]).
struct Tree {
    quota: Arc<Quota>,
    share: Share,
}

static TREES: IrqMutex<alloc::collections::BTreeMap<keel_core::vfs::Ino, Tree>> =
    IrqMutex::new(alloc::collections::BTreeMap::new());

/// The tree rooted at `root` is gone: its quota's reservation goes back.
/// Called from the filesystem's free hook (with its lock held; this takes
/// only the tree table's).
pub fn tree_freed(root: keel_core::vfs::Ino) {
    let gone = TREES.lock().remove(&root);
    drop(gone);
}

/// The quota for a compartment over `root` with `limits`: the tree's own,
/// resized to `limits`, or a new one with its reservation. None for
/// unlimited tmpfs limits (no quota, nothing reserved, as before).
fn tree_quota(root: keel_core::vfs::Ino, limits: &Limits) -> Result<Option<Arc<Quota>>, Errno> {
    if limits.tmpfs_bytes == usize::MAX && limits.tmpfs_nodes == usize::MAX {
        return Ok(None);
    }
    let mut trees = TREES.lock();
    if let Some(tree) = trees.get_mut(&root) {
        // The new limits first, so nothing over the tree grows past them
        // from here; then the reservation, never below what the tree
        // already holds (Phase 3 audit 4, J3): a launch asking for less
        // than the tree has is let in, but its files are refused growth
        // until the tree is back within the limit, and the shared tmpfs
        // stays reserved for all of it.
        let old = (tree.quota.bytes.limit(), tree.quota.nodes.limit());
        tree.quota.bytes.set_limit(limits.tmpfs_bytes);
        tree.quota.nodes.set_limit(limits.tmpfs_nodes);
        let at_least = |limit: usize, used: usize| {
            if limit == usize::MAX {
                limit
            } else {
                limit.max(used)
            }
        };
        let reserve = Limits {
            tmpfs_bytes: at_least(limits.tmpfs_bytes, tree.quota.bytes.used()),
            tmpfs_nodes: at_least(limits.tmpfs_nodes, tree.quota.nodes.used()),
            ..*limits
        };
        if !tree.share.resize(&reserve) {
            tree.quota.bytes.set_limit(old.0);
            tree.quota.nodes.set_limit(old.1);
            return Err(Errno::ENOSPC);
        }
        return Ok(Some(tree.quota.clone()));
    }
    let share = tmpfs_shares().reserve(limits).ok_or(Errno::ENOSPC)?;
    let quota = Arc::new(Quota {
        bytes: Budget::new(limits.tmpfs_bytes),
        nodes: Budget::new(limits.tmpfs_nodes),
    });
    trees.insert(
        root,
        Tree {
            quota: quota.clone(),
            share,
        },
    );
    Ok(Some(quota))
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
/// ENOSPC if its tmpfs quota does not fit in what other trees' quotas
/// leave of the shared tmpfs (Phase 3 audit 2, G6; the quota and its
/// reservation belong to the tree, audit 3, H2); EAGAIN once compartment
/// IDs are used up.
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
    let quota = tree_quota(root, &limits)?;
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
    let compartment = Compartment::new(id, root, limits);
    Ok(Arc::new(match quota {
        Some(quota) => compartment.with_quota(quota),
        None => compartment,
    }))
}
