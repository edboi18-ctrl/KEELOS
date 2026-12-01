//! Compartments (P3-S1, SR-2 to SR-4; ADR 0014): the unit of confinement.
//! Every process belongs to exactly one. A compartment fixes the
//! process's filesystem root, numbers its processes in a PID space of
//! its own, and counts what its processes use against its limits
//! (P3-S4, SR-8).
//!
//! This module holds the object and its accounting, so it is tested on
//! the host. `keel-linux-abi` creates compartments and puts processes in
//! them.
//!
//! PIDs follow Linux PID namespaces, pid_namespaces(7): "The first process
//! created in a new namespace ... has the PID 1", and a process sees only
//! PIDs of its own namespace. A process limit refuses a new process with
//! EAGAIN, as fork(2) does at RLIMIT_NPROC ("EAGAIN ... the RLIMIT_NPROC
//! soft resource limit ... was reached").

use alloc::sync::Arc;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::errno::Errno;
use crate::vfs::Ino;

/// PIDs stay below this, as on Linux with `pid_max` at its largest:
/// proc_sys_kernel(5), /proc/sys/kernel/pid_max, "one greater than the
/// maximum PID", which "can be set to any value up to 2^22
/// (PID_MAX_LIMIT)". So a PID always fits `pid_t`.
pub const PID_MAX: u32 = 1 << 22;

/// What a compartment may use. Later limits (tmpfs bytes and nodes) join
/// this as their accounting lands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Processes alive at once.
    pub processes: u32,
    /// 4 KiB frames of user memory: pages its processes have touched and
    /// their user page tables (see [`Budget`]).
    pub memory_frames: usize,
    /// Bytes of tmpfs file data its files hold (see [`Quota`]).
    pub tmpfs_bytes: usize,
    /// tmpfs nodes it has created.
    pub tmpfs_nodes: usize,
    /// Descriptors each of its processes may hold (EMFILE beyond, as at
    /// RLIMIT_NOFILE; ADR 0042). The kernel's own table size, 1024, caps
    /// it.
    pub handles: usize,
    /// Its system-call and ioctl allowlists (ADR 0041).
    pub profile: &'static crate::profile::Profile,
}

impl Limits {
    /// No limit beyond the kernel's own (the system compartment).
    pub const UNLIMITED: Limits = Limits {
        processes: u32::MAX,
        memory_frames: usize::MAX,
        tmpfs_bytes: usize::MAX,
        tmpfs_nodes: usize::MAX,
        handles: usize::MAX,
        profile: &crate::profile::FULL,
    };

    /// Whether every limit is at or below `ceiling`'s (a factory's, ADR
    /// 0040).
    pub fn fits_within(&self, ceiling: &Limits) -> bool {
        self.processes <= ceiling.processes
            && self.memory_frames <= ceiling.memory_frames
            && self.tmpfs_bytes <= ceiling.tmpfs_bytes
            && self.tmpfs_nodes <= ceiling.tmpfs_nodes
            && self.handles <= ceiling.handles
            && self.profile.within(ceiling.profile)
    }
}

/// A count with a ceiling, shared by everything charged to it. Charging
/// succeeds only if it keeps the count at or below the limit, and is
/// checked and done in one atomic step, so concurrent charges cannot pass
/// the limit together.
#[derive(Debug)]
pub struct Budget {
    used: AtomicUsize,
    limit: AtomicUsize,
}

impl Budget {
    pub fn new(limit: usize) -> Budget {
        Budget {
            used: AtomicUsize::new(0),
            limit: AtomicUsize::new(limit),
        }
    }

    /// Sets a new limit. What is charged stays; below a lower limit no
    /// more is admitted until enough is given back (a private tree's quota
    /// when its manifest asks for less, Phase 3 audit 3, H2).
    pub fn set_limit(&self, limit: usize) {
        self.limit.store(limit, Ordering::Release);
    }

    /// Adds `n` if that keeps the count within the limit.
    #[must_use]
    pub fn try_charge(&self, n: usize) -> bool {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(n)
                    .filter(|&total| total <= self.limit.load(Ordering::Acquire))
            })
            .is_ok()
    }

    /// Gives back `n` charged earlier. Never goes below zero: a mismatch is
    /// a kernel bug, and saturating keeps it from turning into a huge
    /// allowance.
    pub fn uncharge(&self, n: usize) {
        let _ = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used.saturating_sub(n))
            });
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    pub fn limit(&self) -> usize {
        self.limit.load(Ordering::Acquire)
    }
}

/// Bytes of kernel memory held for a compartment by objects its programs
/// can grow (Phase 3 audit E1, ADR 0048): socket queues, pipe buffers,
/// the sockets, pipes and epoll instances themselves, epoll
/// registrations. They are charged to the same frame budget as its user
/// pages, a whole frame for every 4096 bytes or part of them, counted
/// over all its objects together, so many small objects do not each cost
/// a frame. Linux charges the same memory to the memory cgroup
/// (`mem_cgroup_charge_skmem` for socket buffers, `__GFP_ACCOUNT` for
/// pipe pages and `SLAB_ACCOUNT` for epoll items and sockets).
#[derive(Debug)]
pub struct KernelMemory {
    frames: Arc<Budget>,
    bytes: AtomicUsize,
}

/// 4096 bytes: the frame size charges are counted in.
const FRAME: usize = 4096;

fn frames_for(bytes: usize) -> usize {
    bytes.div_ceil(FRAME)
}

impl KernelMemory {
    /// Kernel memory charged to `frames`, a compartment's memory budget.
    pub fn new(frames: Arc<Budget>) -> KernelMemory {
        KernelMemory {
            frames,
            bytes: AtomicUsize::new(0),
        }
    }

    /// Bytes held now.
    pub fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Acquire)
    }

    /// Holds `n` more bytes if the frames they need fit the budget.
    fn try_add(&self, n: usize) -> bool {
        loop {
            let old = self.bytes.load(Ordering::Acquire);
            let Some(new) = old.checked_add(n) else {
                return false;
            };
            let extra = frames_for(new) - frames_for(old);
            if extra > 0 && !self.frames.try_charge(extra) {
                return false;
            }
            // Another charge or release in between: undo and look again,
            // so the frames charged always match the bytes held.
            if self
                .bytes
                .compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
            self.frames.uncharge(extra);
        }
    }

    /// Gives back `n` bytes held earlier.
    fn remove(&self, n: usize) {
        loop {
            let old = self.bytes.load(Ordering::Acquire);
            let new = old.saturating_sub(n);
            if self
                .bytes
                .compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.frames.uncharge(frames_for(old) - frames_for(new));
                return;
            }
        }
    }

    /// A hold of `n` bytes, or None if they do not fit (the caller
    /// answers ENOMEM, or waits as for a full buffer).
    pub fn hold(self: &Arc<Self>, n: usize) -> Option<Held> {
        self.try_add(n).then(|| Held {
            memory: Some(self.clone()),
            bytes: n,
        })
    }
}

/// Bytes held for one object, given back when it is dropped. `Held::none`
/// holds nothing, for objects of the kernel itself.
#[derive(Debug, Default)]
pub struct Held {
    memory: Option<Arc<KernelMemory>>,
    bytes: usize,
}

impl Held {
    pub const fn none() -> Held {
        Held {
            memory: None,
            bytes: 0,
        }
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Changes the hold to `n` bytes: false, changing nothing, if the
    /// growth does not fit. A hold of nothing grows without limit.
    pub fn resize(&mut self, n: usize) -> bool {
        let Some(memory) = &self.memory else {
            self.bytes = n;
            return true;
        };
        if n > self.bytes {
            if !memory.try_add(n - self.bytes) {
                return false;
            }
        } else {
            memory.remove(self.bytes - n);
        }
        self.bytes = n;
        true
    }

    /// A further hold of `n` bytes on the same memory, for a new object
    /// made by the owner of this one.
    pub fn more(&self, n: usize) -> Option<Held> {
        match &self.memory {
            Some(memory) => memory.hold(n),
            None => Some(Held::none()),
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(memory) = &self.memory {
            memory.remove(self.bytes);
        }
    }
}

/// A compartment's share of the tmpfs (P3-S4): the file data its files
/// hold and the nodes it has created. `vfs::Fs` charges it: a file's bytes
/// go to the file's owner, the compartment that created it, or, for a
/// file the kernel created, the first compartment that grows it.
#[derive(Debug)]
pub struct Quota {
    pub bytes: Budget,
    pub nodes: Budget,
}

/// A compartment.
#[derive(Debug)]
pub struct Compartment {
    id: u32,
    root: Ino,
    limits: Limits,
    /// Processes alive now; never above `limits.processes`.
    processes: AtomicU32,
    /// The next PID to hand out. PIDs are not reused yet, so a compartment
    /// can start at most `PID_MAX - 1` processes in its lifetime (PIDs
    /// 1 to `PID_MAX - 1`).
    next_pid: AtomicU32,
    /// User memory of all its processes, in frames.
    memory: Arc<Budget>,
    /// Kernel memory its programs' objects hold, charged to `memory`
    /// (ADR 0048).
    kernel: Arc<KernelMemory>,
    /// None when both tmpfs limits are unlimited (the system compartment):
    /// its files are bounded only by the filesystem's own caps.
    tmpfs: Option<Arc<Quota>>,
    /// The wait status of its PID 1 once that has ended, else -1 (ADR
    /// 0040: what `compartment_wait` reports to the launcher).
    lead_status: AtomicI64,
    /// Calls and operations its profile has refused (ADR 0041).
    denied: AtomicU64,
    /// The rate limit on its denial records in the audit log (ADR 0045).
    audit_limit: crate::audit::Limiter,
    /// Its tmpfs quota's share of the tmpfs every compartment shares,
    /// reserved while it lives ([`TmpfsShares`], Phase 3 audit 2, G6).
    _share: Option<Share>,
}

/// The tmpfs every compartment shares, as quotas reserve it (Phase 3
/// audit 2, G6): the sum of the reserved quotas never passes these
/// budgets, so each compartment can always use its own quota whatever
/// the others hold, and what lies outside them (a share kept back for
/// the system tree) stays for the system compartment. An unlimited part
/// of a quota reserves nothing: only a factory with no tmpfs ceiling,
/// which only the system compartment's own programs hold, can make one.
#[derive(Debug)]
pub struct TmpfsShares {
    pub bytes: Budget,
    pub nodes: Budget,
}

impl TmpfsShares {
    pub fn new(bytes: usize, nodes: usize) -> TmpfsShares {
        TmpfsShares {
            bytes: Budget::new(bytes),
            nodes: Budget::new(nodes),
        }
    }

    /// Reserves `limits`' finite tmpfs bytes and nodes, or nothing if
    /// either does not fit.
    pub fn reserve(self: &Arc<Self>, limits: &Limits) -> Option<Share> {
        let finite = |n: usize| if n == usize::MAX { 0 } else { n };
        let (bytes, nodes) = (finite(limits.tmpfs_bytes), finite(limits.tmpfs_nodes));
        if !self.bytes.try_charge(bytes) {
            return None;
        }
        if !self.nodes.try_charge(nodes) {
            self.bytes.uncharge(bytes);
            return None;
        }
        Some(Share {
            shares: self.clone(),
            bytes,
            nodes,
        })
    }
}

impl Share {
    /// Changes the reservation to `limits`' finite tmpfs parts: false,
    /// changing nothing, if the growth does not fit.
    pub fn resize(&mut self, limits: &Limits) -> bool {
        let finite = |n: usize| if n == usize::MAX { 0 } else { n };
        let (bytes, nodes) = (finite(limits.tmpfs_bytes), finite(limits.tmpfs_nodes));
        let grow =
            |budget: &Budget, from: usize, to: usize| to <= from || budget.try_charge(to - from);
        if !grow(&self.shares.bytes, self.bytes, bytes) {
            return false;
        }
        if !grow(&self.shares.nodes, self.nodes, nodes) {
            if bytes > self.bytes {
                self.shares.bytes.uncharge(bytes - self.bytes);
            }
            return false;
        }
        if bytes < self.bytes {
            self.shares.bytes.uncharge(self.bytes - bytes);
        }
        if nodes < self.nodes {
            self.shares.nodes.uncharge(self.nodes - nodes);
        }
        (self.bytes, self.nodes) = (bytes, nodes);
        true
    }
}

/// A reservation of the shared tmpfs for one tree's quota, given back
/// when it is dropped.
#[derive(Debug)]
pub struct Share {
    shares: Arc<TmpfsShares>,
    bytes: usize,
    nodes: usize,
}

impl Drop for Share {
    fn drop(&mut self) {
        self.shares.bytes.uncharge(self.bytes);
        self.shares.nodes.uncharge(self.nodes);
    }
}

impl Compartment {
    /// A compartment whose processes see `root` as `/`.
    pub fn new(id: u32, root: Ino, limits: Limits) -> Compartment {
        let memory = Arc::new(Budget::new(limits.memory_frames));
        Compartment {
            id,
            root,
            limits,
            processes: AtomicU32::new(0),
            next_pid: AtomicU32::new(1),
            memory: memory.clone(),
            kernel: Arc::new(KernelMemory::new(memory)),
            tmpfs: (limits.tmpfs_bytes != usize::MAX || limits.tmpfs_nodes != usize::MAX).then(
                || {
                    Arc::new(Quota {
                        bytes: Budget::new(limits.tmpfs_bytes),
                        nodes: Budget::new(limits.tmpfs_nodes),
                    })
                },
            ),
            lead_status: AtomicI64::new(-1),
            denied: AtomicU64::new(0),
            audit_limit: crate::audit::Limiter::new(),
            _share: None,
        }
    }

    /// The same compartment, holding `share` of the shared tmpfs for as
    /// long as it lives.
    pub fn holding(mut self, share: Share) -> Compartment {
        self._share = Some(share);
        self
    }

    /// The same compartment, charging its files to `quota`, which another
    /// compartment over the same tree may share (a private tree keeps one
    /// quota across launches, Phase 3 audit 3, H2).
    pub fn with_quota(mut self, quota: Arc<Quota>) -> Compartment {
        self.tmpfs = Some(quota);
        self
    }

    /// The rate limit on its denial records in the audit log (ADR 0045).
    pub fn audit_limiter(&self) -> &crate::audit::Limiter {
        &self.audit_limit
    }

    /// Counts a refusal by its profile, and returns how many there have
    /// been before this one.
    pub fn note_denied(&self) -> u64 {
        self.denied.fetch_add(1, Ordering::Relaxed)
    }

    /// How many calls and operations its profile has refused.
    pub fn denied(&self) -> u64 {
        self.denied.load(Ordering::Relaxed)
    }

    /// Records the wait status of its PID 1, which has ended.
    pub fn set_lead_status(&self, status: i32) {
        self.lead_status.store(i64::from(status), Ordering::Release);
    }

    /// The wait status of its PID 1, if that has ended.
    pub fn lead_status(&self) -> Option<i32> {
        let s = self.lead_status.load(Ordering::Acquire);
        (s >= 0).then_some(s as i32)
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    /// The directory its processes see as `/`; lookups never leave it.
    pub fn root(&self) -> Ino {
        self.root
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Its allowlists (ADR 0041), fixed when it was made.
    pub fn profile(&self) -> &'static crate::profile::Profile {
        self.limits.profile
    }

    /// The user-memory budget its processes' address spaces charge.
    pub fn memory(&self) -> &Arc<Budget> {
        &self.memory
    }

    /// The kernel memory its programs' objects hold (ADR 0048), charged
    /// to [`Compartment::memory`].
    pub fn kernel_memory(&self) -> &Arc<KernelMemory> {
        &self.kernel
    }

    /// Its tmpfs quota, if it has limits there.
    pub fn tmpfs(&self) -> Option<&Arc<Quota>> {
        self.tmpfs.as_ref()
    }

    /// Processes alive in it now.
    pub fn processes(&self) -> u32 {
        self.processes.load(Ordering::Relaxed)
    }

    /// Admits one more process: counts it against the process limit and
    /// gives it the next PID. EAGAIN at the limit or when the PID space is
    /// used up. The count drops when the returned [`Member`] is dropped.
    pub fn admit(self: &Arc<Self>) -> Result<Member, Errno> {
        // Count first, so two concurrent admissions cannot both pass the
        // limit: the update only succeeds from a value below it.
        self.processes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.limits.processes).then_some(n + 1)
            })
            .map_err(|_| Errno::EAGAIN)?;
        let pid = self
            .next_pid
            .try_update(Ordering::AcqRel, Ordering::Acquire, |p| {
                (p < PID_MAX).then_some(p + 1)
            });
        match pid {
            Ok(pid) => Ok(Member {
                compartment: self.clone(),
                pid,
            }),
            Err(_) => {
                self.processes.fetch_sub(1, Ordering::AcqRel);
                Err(Errno::EAGAIN)
            }
        }
    }
}

/// A process's place in its compartment: the compartment and the PID it
/// has there. Dropping it gives the process slot back.
#[derive(Debug)]
pub struct Member {
    compartment: Arc<Compartment>,
    pid: u32,
}

impl Member {
    pub fn compartment(&self) -> &Arc<Compartment> {
        &self.compartment
    }

    /// The PID inside the compartment (what getpid(2) returns).
    pub fn pid(&self) -> u32 {
        self.pid
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        self.compartment.processes.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tmpfs_shares_are_reserved_while_a_compartment_lives() {
        let shares = Arc::new(TmpfsShares::new(100, 10));
        let limits = |bytes, nodes| Limits {
            tmpfs_bytes: bytes,
            tmpfs_nodes: nodes,
            ..Limits::UNLIMITED
        };
        let a = shares.reserve(&limits(60, 4)).unwrap();
        assert!(shares.reserve(&limits(50, 1)).is_none(), "bytes do not fit");
        assert!(shares.reserve(&limits(10, 7)).is_none(), "nodes do not fit");
        assert_eq!(
            (shares.bytes.used(), shares.nodes.used()),
            (60, 4),
            "a refusal takes nothing"
        );
        // Unlimited parts reserve nothing (the system's own compartments).
        let b = shares.reserve(&limits(usize::MAX, 6)).unwrap();
        assert_eq!((shares.bytes.used(), shares.nodes.used()), (60, 10));
        let c = Compartment::new(1, crate::vfs::ROOT, limits(60, 4)).holding(a);
        drop(c);
        assert_eq!(shares.bytes.used(), 0, "given back with its compartment");
        drop(b);
        assert_eq!(shares.nodes.used(), 0);
        assert!(shares.reserve(&limits(100, 10)).is_some());
    }

    use super::*;
    use crate::vfs::ROOT;

    #[test]
    fn kernel_memory_charges_frames_for_bytes_held_together() {
        let frames = Arc::new(Budget::new(3));
        let k = Arc::new(KernelMemory::new(frames.clone()));
        // Many small holds share frames: 4096 bytes in 1-byte holds is one.
        let small: Vec<Held> = (0..4096).map(|_| k.hold(1).unwrap()).collect();
        assert_eq!((k.bytes(), frames.used()), (4096, 1));
        let one_more = k.hold(1).unwrap();
        assert_eq!(frames.used(), 2);
        // Past the budget: refused, nothing changed.
        assert!(k.hold(2 * 4096).is_none());
        assert_eq!((k.bytes(), frames.used()), (4097, 2));
        let mut big = k.hold(4095).unwrap();
        assert_eq!((k.bytes(), frames.used()), (8192, 2));
        assert!(!big.resize(4096 * 3));
        assert_eq!((big.bytes(), frames.used()), (4095, 2));
        assert!(big.resize(4096 + 4095));
        assert_eq!(frames.used(), 3);
        assert!(big.resize(10));
        assert_eq!((k.bytes(), frames.used()), (4096 + 1 + 10, 2));
        drop(small);
        drop(one_more);
        assert_eq!((k.bytes(), frames.used()), (10, 1));
        // The same budget's user pages and kernel bytes share the limit.
        assert!(frames.try_charge(2));
        assert!(big.more(1).is_some(), "within the frame already held");
        assert!(big.more(4096).is_none(), "no frame left");
        frames.uncharge(2);
        drop(big);
        assert_eq!((k.bytes(), frames.used()), (0, 0));
        // A hold of nothing never charges.
        let mut none = Held::none();
        assert!(none.resize(1 << 40));
        assert!(none.more(1 << 40).is_some());
    }

    #[test]
    fn kernel_memory_holds_concurrently_stay_within_the_limit() {
        let frames = Arc::new(Budget::new(64));
        let k = Arc::new(KernelMemory::new(frames.clone()));
        let all = std::sync::Barrier::new(8);
        let held: Vec<usize> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        let mut mine = Vec::new();
                        for i in 0..4000 {
                            if let Some(h) = k.hold(100 + i % 300) {
                                mine.push(h);
                            }
                            if i % 3 == 0 {
                                mine.pop();
                            }
                            assert!(frames.used() <= 64);
                        }
                        // All threads' holds are alive together here.
                        all.wait();
                        let sum = mine.iter().map(Held::bytes).sum::<usize>();
                        assert_eq!(frames.used(), k.bytes().div_ceil(4096));
                        all.wait();
                        sum
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).collect()
        });
        // What was held at once fits the 64 frames, and every frame came
        // back with the holds.
        assert!(held.iter().sum::<usize>() <= 64 * 4096);
        assert!(
            held.iter().sum::<usize>() > 60 * 4096,
            "the budget was filled"
        );
        assert_eq!((k.bytes(), frames.used()), (0, 0));
    }

    fn compartment(processes: u32) -> Arc<Compartment> {
        Arc::new(Compartment::new(
            1,
            ROOT,
            Limits {
                processes,
                ..Limits::UNLIMITED
            },
        ))
    }

    #[test]
    fn limits_fit_beneath_a_ceiling_field_by_field() {
        let ceiling = Limits {
            processes: 64,
            memory_frames: 1000,
            tmpfs_bytes: 4096,
            tmpfs_nodes: 10,
            handles: 64,
            profile: &crate::profile::DEFAULT,
        };
        assert!(ceiling.fits_within(&ceiling));
        assert!(ceiling.fits_within(&Limits::UNLIMITED));
        assert!(!Limits::UNLIMITED.fits_within(&ceiling));
        for over in [
            Limits {
                processes: 65,
                ..ceiling
            },
            Limits {
                memory_frames: 1001,
                ..ceiling
            },
            Limits {
                tmpfs_bytes: 4097,
                ..ceiling
            },
            Limits {
                tmpfs_nodes: 11,
                ..ceiling
            },
            Limits {
                handles: 65,
                ..ceiling
            },
            // A profile beyond the ceiling's (ADR 0041).
            Limits {
                profile: &crate::profile::FULL,
                ..ceiling
            },
        ] {
            assert!(!over.fits_within(&ceiling), "{over:?}");
        }
        let c = compartment(2);
        assert_eq!(c.lead_status(), None);
        c.set_lead_status(3 << 8);
        assert_eq!(c.lead_status(), Some(3 << 8));
    }

    #[test]
    fn pids_start_at_one_in_each_compartment() {
        let a = compartment(10);
        let b = compartment(10);
        let a1 = a.admit().unwrap();
        let a2 = a.admit().unwrap();
        let b1 = b.admit().unwrap();
        assert_eq!((a1.pid(), a2.pid(), b1.pid()), (1, 2, 1));
    }

    #[test]
    fn the_process_limit_refuses_with_eagain_and_frees_on_drop() {
        let c = compartment(2);
        let first = c.admit().unwrap();
        let second = c.admit().unwrap();
        assert_eq!(c.admit().unwrap_err(), Errno::EAGAIN);
        assert_eq!(c.processes(), 2);
        drop(first);
        assert_eq!(c.processes(), 1);
        let third = c.admit().unwrap();
        // PIDs are not reused.
        assert_eq!(third.pid(), 3);
        drop((second, third));
        assert_eq!(c.processes(), 0);
    }

    #[test]
    fn an_exhausted_pid_space_refuses_without_leaking_a_slot() {
        let c = compartment(10);
        c.next_pid.store(PID_MAX - 1, Ordering::Relaxed);
        assert_eq!(c.admit().unwrap().pid(), PID_MAX - 1);
        assert_eq!(c.admit().unwrap_err(), Errno::EAGAIN);
        assert_eq!(c.processes(), 0, "the refused admission gave its slot back");
    }

    #[test]
    fn a_budget_charges_up_to_its_limit_exactly() {
        let b = Budget::new(10);
        assert!(b.try_charge(4));
        assert!(b.try_charge(6));
        assert!(!b.try_charge(1), "11 > 10");
        assert_eq!(b.used(), 10, "a refused charge adds nothing");
        b.uncharge(3);
        assert!(b.try_charge(3));
        let huge = Budget::new(usize::MAX);
        assert!(huge.try_charge(usize::MAX));
        assert!(!huge.try_charge(1), "overflow is refused, not wrapped");
        b.uncharge(100);
        assert_eq!(b.used(), 0, "uncharging never goes below zero");
    }

    #[test]
    fn concurrent_charges_never_pass_the_limit() {
        let b = Budget::new(1000);
        let granted: usize = std::thread::scope(|s| {
            let workers: Vec<_> = (0..16)
                .map(|_| s.spawn(|| (0..200).filter(|_| b.try_charge(1)).count()))
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).sum()
        });
        assert_eq!((granted, b.used()), (1000, 1000));
    }

    #[test]
    fn concurrent_admissions_never_pass_the_limit() {
        let c = compartment(8);
        let admitted: Vec<_> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..32).map(|_| s.spawn(|| c.admit().ok())).collect();
            workers
                .into_iter()
                .filter_map(|w| w.join().unwrap())
                .collect()
        });
        assert_eq!(admitted.len(), 8);
        assert_eq!(c.processes(), 8);
    }
}
