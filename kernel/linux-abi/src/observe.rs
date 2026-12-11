//! What Wine's processes ask of the kernel (P4-S3, ADR 0063): every
//! system call, multiplexer operation and ioctl request a process running
//! a program under `/opt/wine/` makes, as it reaches its compartment's
//! profile check, allowed or not. The `wine-console` profile
//! (`keel_core::profile::WINE_CONSOLE`) is that set, and a phase 4 test
//! checks that Wine's runs stay within it.
//!
//! Compiled only into kernels built with `debug-tracing` (test builds;
//! SR-21, ADR 0043), and off until a test turns it on.

use alloc::collections::BTreeSet;
use core::sync::atomic::{AtomicBool, Ordering};

use keel_core::profile::Class;
use keel_hal::sync::IrqMutex;

type ProcessRef = alloc::sync::Arc<IrqMutex<crate::process::Process>>;

static ON: AtomicBool = AtomicBool::new(false);
static SEEN: IrqMutex<Observed> = IrqMutex::new(Observed::new());

/// What Wine's processes made, as numbers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Observed {
    /// System-call numbers that reached the profile check.
    pub calls: BTreeSet<u64>,
    /// `clone`'s whole flags argument.
    pub clone: BTreeSet<u64>,
    /// `fcntl`'s command.
    pub fcntl: BTreeSet<u64>,
    /// `prctl`'s option.
    pub prctl: BTreeSet<u64>,
    /// `madvise`'s advice.
    pub madvise: BTreeSet<u64>,
    /// ioctl requests, by the class of object (`class_index`).
    pub ioctl: BTreeSet<(u8, u32)>,
    /// Calls and ioctls the compartment's profile refused: the number
    /// and, for a multiplexer or an ioctl, the operation.
    pub denied: BTreeSet<(u64, Option<u64>)>,
}

impl Observed {
    const fn new() -> Observed {
        Observed {
            calls: BTreeSet::new(),
            clone: BTreeSet::new(),
            fcntl: BTreeSet::new(),
            prctl: BTreeSet::new(),
            madvise: BTreeSet::new(),
            ioctl: BTreeSet::new(),
            denied: BTreeSet::new(),
        }
    }
}

/// Every class of object, in the order [`class_index`] numbers them.
pub const CLASSES: [Class; 6] = [
    Class::Terminal,
    Class::File,
    Class::Directory,
    Class::Pipe,
    Class::Socket,
    Class::Other,
];

/// A stable number for an ioctl's object class, for sorting: its place
/// in [`CLASSES`].
pub fn class_index(class: Class) -> u8 {
    CLASSES.iter().position(|c| *c == class).unwrap_or(0) as u8
}

/// Starts (clearing what was seen) or stops recording.
pub fn set(on: bool) {
    if on {
        *SEEN.lock() = Observed::new();
    }
    ON.store(on, Ordering::Relaxed);
}

/// What has been recorded since [`set`]`(true)`.
pub fn seen() -> Observed {
    SEEN.lock().clone()
}

fn is_wine(p: &ProcessRef) -> bool {
    p.lock().exe.starts_with(b"/opt/wine/")
}

/// Records system call `number` with `a`, and whether the profile
/// allowed it.
pub fn note_call(p: &ProcessRef, number: u64, a: &[u64; 6], allowed: bool) {
    if !ON.load(Ordering::Relaxed) || !is_wine(p) {
        return;
    }
    // The operation argument of each multiplexer, as the profile reads it
    // (`Profile::check`).
    let op = match number {
        56 => Some(a[0]),
        72 => Some(a[1] & 0xffff_ffff),
        157 => Some(a[0] & 0xffff_ffff),
        28 => Some(a[2] & 0xffff_ffff),
        _ => None,
    };
    let mut seen = SEEN.lock();
    seen.calls.insert(number);
    if let Some(op) = op {
        let set = match number {
            56 => &mut seen.clone,
            72 => &mut seen.fcntl,
            157 => &mut seen.prctl,
            _ => &mut seen.madvise,
        };
        set.insert(op);
    }
    if !allowed {
        seen.denied.insert((number, op));
    }
}

/// Records ioctl `request` on an object of `class`, and whether the
/// profile allowed it.
pub fn note_ioctl(p: &ProcessRef, class: Class, request: u32, allowed: bool) {
    if !ON.load(Ordering::Relaxed) || !is_wine(p) {
        return;
    }
    let mut seen = SEEN.lock();
    seen.ioctl.insert((class_index(class), request));
    if !allowed {
        seen.denied.insert((16, Some(u64::from(request))));
    }
}
