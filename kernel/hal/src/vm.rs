//! User address spaces (P1-T9) and the checked user-memory copy routines
//! (P1-S2; SR-13, SR-19).
//!
//! An address space is a top-level page table whose upper half is the
//! kernel's (shared entries 256-511, created at boot) and whose lower half
//! starts empty. User pages are created on first touch (demand paging) as
//! fresh zeroed frames (SR-18), so reservations such as a 64 GiB
//! PROT_NONE region cost no memory. `duplicate` shares every page
//! copy-on-write; the first write through either copy gets a private page.
//!
//! The kernel touches user memory only through `copy_to_user` and
//! `copy_from_user`. They check the range against the user half with
//! checked arithmetic before touching anything, lift SMAP only around one
//! `rep movsb`, and turn an unresolvable fault into EFAULT instead of a
//! panic. No other kernel code dereferences user addresses.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use keel_core::compartment::Budget;
use keel_core::frame::Frame;
use keel_core::paging::{self, Flags, PageSize, TableAccess};
use keel_core::vm::{self, Backing, FaultAction, Layout, Placement, Prot, VmError};

use crate::arch::x86_64::cpu;
use crate::arch::x86_64::idt::{TrapFrame, page_fault};
use crate::arch::x86_64::paging::{DirectMapTables, kernel_root};
use crate::memory;
use crate::sync::IrqMutex;

/// Page tables for the user half. Same as `DirectMapTables`, except that
/// new tables come from the reserve-checked allocator
/// (`memory::allocate_zeroed_user`): a program touching one page in each
/// of many 2 MiB or 1 GiB regions makes the kernel allocate a table per
/// page, and those frames must not come out of the kernel's reserve either
/// (F-0011). Each table is also charged to the address space's account,
/// so it counts against its compartment's memory limit (P3-S4).
struct UserTables<'a>(DirectMapTables, &'a mut Account);

impl TableAccess for UserTables<'_> {
    fn allocate_table(&mut self) -> Option<Frame> {
        if !self.1.charge(1) {
            return None;
        }
        let frame = memory::allocate_zeroed_user();
        if frame.is_none() {
            self.1.uncharge(1);
        }
        frame
    }

    fn table(&mut self, frame: Frame) -> &mut [u64; 512] {
        self.0.table(frame)
    }
}

/// The user frames an address space holds, counted for its compartment's
/// memory limit (P3-S4, ADR 0014): every present user page and every
/// parked one (a page counts in each space that maps it, so pages shared
/// copy-on-write are counted more than once, never less), plus every user
/// page table. Updated only with the space's lock held. Before a budget is
/// attached the count only grows locally; attaching charges it all.
struct Account {
    frames: usize,
    budget: Option<Arc<Budget>>,
}

impl Account {
    /// Counts `n` more frames, if the budget (when attached) allows.
    fn charge(&mut self, n: usize) -> bool {
        if let Some(budget) = &self.budget
            && !budget.try_charge(n)
        {
            return false;
        }
        self.frames += n;
        true
    }

    fn uncharge(&mut self, n: usize) {
        self.frames = self.frames.saturating_sub(n);
        if let Some(budget) = &self.budget {
            budget.uncharge(n);
        }
    }
}

const PAGE: u64 = vm::PAGE;

/// Reads one page of a mapped file: fills `page` from file `object` at
/// `offset` and returns how many bytes the file had there (the rest stays
/// zero), or `None` if the page starts at or beyond the end of the file.
pub type FileReader = fn(object: u64, offset: u64, page: &mut [u8; 4096]) -> Option<usize>;

/// Installed by the personality that owns the files (`linux-abi`). Called
/// from the page-fault path with the address-space lock held, so it may
/// take the filesystem lock: nothing takes an address-space lock while
/// holding the filesystem lock (no user memory is touched under it).
static FILE_READER: IrqMutex<Option<FileReader>> = IrqMutex::new(None);

pub fn set_file_reader(reader: FileReader) {
    *FILE_READER.lock() = Some(reader);
}

/// Told when an address space starts (true) or stops (false) mapping a
/// file, by `Backing::object`, so the owner of the files keeps a mapped
/// file alive after its last name and handle are gone (ADR 0022). Called
/// without any address-space lock held; it may take the filesystem lock.
pub type ObjectHook = fn(object: u64, mapped: bool);

static OBJECT_HOOK: IrqMutex<Option<ObjectHook>> = IrqMutex::new(None);

pub fn set_object_hook(hook: ObjectHook) {
    *OBJECT_HOOK.lock() = Some(hook);
}

/// Told that an address space may have stopped mapping the pages of file
/// `object` at file offsets `[from, to)`: unmapped, replaced, or given up
/// by a fault (review 3, finding 2). The owner of the files frees the
/// cached pages of that part that no address space maps any more
/// ([`shared_write_back_range`]), so every cached page is mapped, and
/// charged, somewhere. Called without any address-space lock held; it may
/// take the filesystem lock.
pub type ReleaseHook = fn(object: u64, from: u64, to: u64);

static RELEASE_HOOK: IrqMutex<Option<ReleaseHook>> = IrqMutex::new(None);

pub fn set_release_hook(hook: ReleaseHook) {
    *RELEASE_HOOK.lock() = Some(hook);
}

/// Reports the file parts one operation released. Before the operation's
/// [`report_objects`]: an unmapped file may be unpinned and freed there,
/// after which its pages could no longer be written back.
fn report_released(parts: alloc::vec::Vec<(u64, u64, u64)>) {
    if parts.is_empty() {
        return;
    }
    let Some(hook) = *RELEASE_HOOK.lock() else {
        return;
    };
    for (object, from, to) in parts {
        hook(object, from, to);
    }
}

/// Reports one operation's changes, netted per file (MAP_FIXED over a
/// mapping of the same file removes and adds it in one operation, which
/// must not look like an unmap): the hook sees a file only if the
/// operation really started or stopped mapping it.
fn report_objects(changes: alloc::vec::Vec<(u64, bool)>) {
    if changes.is_empty() {
        return;
    }
    let mut net: BTreeMap<u64, i64> = BTreeMap::new();
    for (object, mapped) in changes {
        *net.entry(object).or_insert(0) += if mapped { 1 } else { -1 };
    }
    let Some(hook) = *OBJECT_HOOK.lock() else {
        return;
    };
    // Pins first, then unpins: nothing is freed that this operation also
    // keeps.
    for (&object, &n) in &net {
        if n > 0 {
            hook(object, true);
        }
    }
    for (&object, &n) in &net {
        if n < 0 {
            hook(object, false);
        }
    }
}

/// The frames of file pages mapped MAP_SHARED (ADR 0021), by (file,
/// page-aligned offset). Every shared mapping of a page maps this frame,
/// so their stores are seen by each other; the cache holds one reference
/// to each frame, each mapping one more. Pages enter at a mapping's first
/// fault and stay while the file has them and some address space maps
/// it: `shared_truncate` drops those past a new end, `shared_forget` all
/// of a file's, and `shared_write_back` puts them back in the file once
/// nothing maps it (Phase 3 audit 2, G7). So each is charged: a mapping
/// charges its address space one frame per page, as for any present
/// page.
///
/// Lock order: an address-space lock, then this one. The `FileReader` is
/// called with neither this lock nor the filesystem's held by the caller
/// beyond the call, and `keel-linux-abi` takes this lock after the
/// filesystem's, never the reverse.
static SHARED_PAGES: IrqMutex<BTreeMap<(u64, u64), Frame>> = IrqMutex::new(BTreeMap::new());

/// Copies the bytes of `object` from `offset` that shared pages hold over
/// `buf` (which read(2) filled from the file): a store through a shared
/// mapping is the file's newest data.
pub fn shared_read(object: u64, offset: u64, buf: &mut [u8]) {
    each_shared_page(object, offset, buf.len(), |frame, at, range| {
        let _ = memory::read_frame_at(frame, at, &mut buf[range]);
    });
}

/// Copies `data`, just written to `object` at `offset` by write(2), into
/// the shared pages that hold that part of the file, so every mapping
/// sees it.
pub fn shared_write(object: u64, offset: u64, data: &[u8]) {
    each_shared_page(object, offset, data.len(), |frame, at, range| {
        let _ = memory::write_frame_at(frame, at, &data[range]);
    });
}

/// Calls `f(frame, offset in frame, range of the caller's buffer)` for
/// each shared page of `object` overlapping `[offset, offset + len)`.
fn each_shared_page(
    object: u64,
    offset: u64,
    len: usize,
    mut f: impl FnMut(Frame, usize, core::ops::Range<usize>),
) {
    let Some(end) = offset.checked_add(len as u64) else {
        return;
    };
    let pages = SHARED_PAGES.lock();
    let first = offset & !(PAGE - 1);
    for (&(_, page), &frame) in pages.range((object, first)..(object, end)) {
        let from = page.max(offset);
        let to = (page + PAGE).min(end);
        f(
            frame,
            (from - page) as usize,
            (from - offset) as usize..(to - offset) as usize,
        );
    }
}

/// The file `object` now ends at `len` (ftruncate(2)): its shared pages
/// wholly past the end leave the cache, and the bytes past the end in the
/// page that holds it become zero, as the file's own bytes do ("the
/// extended part reads as null bytes" if it grows again). A mapping that
/// already has a dropped page keeps its frame until unmapped; Linux would
/// unmap it, so that a later access gets SIGBUS (ADR 0021).
pub fn shared_truncate(object: u64, len: u64) {
    let mut pages = SHARED_PAGES.lock();
    let keep_to = len.next_multiple_of(PAGE);
    let gone: alloc::vec::Vec<u64> = pages
        .range((object, keep_to)..=(object, u64::MAX))
        .map(|(&(_, page), _)| page)
        .collect();
    for page in gone {
        if let Some(frame) = pages.remove(&(object, page)) {
            let _ = memory::release(frame);
        }
    }
    if !len.is_multiple_of(PAGE)
        && let Some(&frame) = pages.get(&(object, len & !(PAGE - 1)))
    {
        let at = (len % PAGE) as usize;
        let zeros = [0u8; PAGE as usize];
        let _ = memory::write_frame_at(frame, at, &zeros[at..]);
    }
}

/// No address space maps `object` any more (Phase 3 audit 2, G7): its
/// cached pages would otherwise stay, charged to no compartment, until
/// the file shrinks or goes. For each page, `put(offset, page)` is called;
/// `put` takes the filesystem's lock, calls `page.take()` for the page's
/// bytes ([`WriteBackPage::take`]), writes them into the file, and calls
/// `page.put_back()` if that fails, all before it lets go of the
/// filesystem's lock.
///
/// Each page is checked, read and removed in one hold of the cache's lock
/// (Phase 3 audit 3, H1). Reading a frame outside it, as the first version
/// did, read whatever the frame held after a second write-back of the
/// same file had freed it and someone else had been given it: another
/// process's memory, written into the file. Under the lock no mapping can
/// take the page (a fault takes its reference under the same lock) and no
/// one can free it. Doing it all inside the filesystem's lock keeps a
/// write(2) and a fault from seeing the file between the removal and the
/// write: the file and the page change together.
///
/// Lock order: the filesystem's (taken by `put`), then the cache's, as
/// everywhere else.
pub fn shared_write_back(object: u64, put: impl FnMut(u64, &mut WriteBackPage)) {
    shared_write_back_range(object, 0, u64::MAX, put);
}

/// As [`shared_write_back`], for the cached pages of `object` at file
/// offsets in `[from, to)` that no address space maps (review 3, finding
/// 2): every cached page is then mapped somewhere, and charged to each
/// address space that maps it. Only pages held by the cache alone are
/// handed to `put`; `take` checks again under the cache's lock.
pub fn shared_write_back_range(
    object: u64,
    from: u64,
    to: u64,
    mut put: impl FnMut(u64, &mut WriteBackPage),
) {
    if from >= to {
        return;
    }
    let first = from & !(PAGE - 1);
    let offsets: alloc::vec::Vec<u64> = SHARED_PAGES
        .lock()
        .range((object, first)..(object, to))
        .filter(|(_, frame)| memory::references(**frame) == 1)
        .map(|(&(_, offset), _)| offset)
        .collect();
    #[cfg(feature = "test-hooks")]
    test_hooks::write_back_pause(offsets.len());
    for offset in offsets {
        let mut page = WriteBackPage {
            object,
            offset,
            taken: None,
        };
        put(offset, &mut page);
        // Freed once the bytes are in the file, outside both locks.
        if let Some(frame) = page.taken {
            let _ = memory::release(frame);
        }
    }
}

/// One page of a write-back ([`shared_write_back`]), handed to the caller
/// inside the filesystem's lock.
pub struct WriteBackPage {
    object: u64,
    offset: u64,
    taken: Option<Frame>,
}

impl WriteBackPage {
    /// The page's bytes, the page taken out of the cache; None if it is
    /// gone or a mapping holds it (that mapping charges it, and it goes
    /// when that mapping does). Checked, read and removed in one hold of
    /// the cache's lock (Phase 3 audit 3, H1).
    pub fn take(&mut self) -> Option<[u8; PAGE as usize]> {
        let mut cache = SHARED_PAGES.lock();
        let &frame = cache.get(&(self.object, self.offset))?;
        // The cache's own reference only: no mapping holds it.
        if memory::references(frame) != 1 {
            return None;
        }
        let mut bytes = [0u8; PAGE as usize];
        memory::read_frame_at(frame, 0, &mut bytes).ok()?;
        cache.remove(&(self.object, self.offset));
        self.taken = Some(frame);
        Some(bytes)
    }

    /// The bytes could not be written into the file (a frozen image's file
    /// is read-only): the page goes back into the cache, so they are not
    /// lost (Phase 4 audit, J1). Called inside the filesystem's lock, as
    /// `take` was, so no fault has read the file meanwhile and nothing
    /// else can have cached the page.
    pub fn put_back(&mut self) {
        if let Some(frame) = self.taken.take() {
            let mut cache = SHARED_PAGES.lock();
            let spare = match cache.entry((self.object, self.offset)) {
                alloc::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(frame);
                    None
                }
                alloc::collections::btree_map::Entry::Occupied(_) => Some(frame),
            };
            drop(cache);
            if let Some(frame) = spare {
                let _ = memory::release(frame);
            }
        }
    }
}

/// Self-test hooks, only in builds with the self-tests (ADR 0043).
#[cfg(feature = "test-hooks")]
pub mod test_hooks {
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// A write-back of a file with exactly this many cached pages sleeps
    /// once, 1 s, between finding its pages and handling them: where a
    /// timer interrupt could switch it out (Phase 3 audit 3, H1).
    static PAUSE_AT: AtomicUsize = AtomicUsize::new(0);

    pub fn pause_write_back_of(pages: usize) {
        PAUSE_AT.store(pages, Ordering::Relaxed);
    }

    pub(super) fn write_back_pause(pages: usize) {
        if pages != 0
            && PAUSE_AT
                .compare_exchange(pages, 0, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            crate::sched::sleep_ms(1000);
        }
    }
}

/// Drops every shared page of `object` (the file is gone).
pub fn shared_forget(object: u64) {
    shared_truncate(object, 0);
}

/// Shared pages held in the cache (tests).
pub fn shared_pages() -> usize {
    SHARED_PAGES.lock().len()
}

/// The cached frame of `object`'s page at `offset`, made on first use
/// from the file's bytes (zero past its end), with a reference taken for
/// the caller under the cache's lock, so nothing can free it before the
/// caller maps it (Phase 3 audit 3, H1). None if the page starts at or
/// past the end of the file, or memory runs out.
fn shared_frame(object: u64, offset: u64) -> Option<Frame> {
    {
        let cache = SHARED_PAGES.lock();
        if let Some(&frame) = cache.get(&(object, offset)) {
            return memory::retain(frame).ok().map(|()| frame);
        }
    }
    // Read the file before taking a frame (a page past the end costs
    // nothing), without holding the cache lock.
    let mut contents = [0u8; 4096];
    let reader = (*FILE_READER.lock())?;
    let filled = reader(object, offset, &mut contents)?.min(contents.len());
    let frame = memory::allocate_zeroed_user()?;
    if filled > 0 && memory::fill_frame(frame, &contents[..filled]).is_err() {
        let _ = memory::release(frame);
        return None;
    }
    let mut cache = SHARED_PAGES.lock();
    // Another fault may have made it meanwhile: the one in the cache is
    // the page, and this frame goes.
    if let Some(&cached) = cache.get(&(object, offset)) {
        // Retained in this same hold of the lock, so the page cannot leave
        // the cache first (Phase 3 audit 4, a note).
        let got = memory::retain(cached).ok().map(|()| cached);
        drop(cache);
        let _ = memory::release(frame);
        return got;
    }
    // The cache's reference, and the caller's.
    if memory::retain(frame).is_err() {
        drop(cache);
        let _ = memory::release(frame);
        return None;
    }
    cache.insert((object, offset), frame);
    Some(frame)
}

/// Page-table rights for a user page with VMA protection `prot`.
/// `writable` is false for pages shared copy-on-write.
fn user_flags(prot: Prot, writable: bool) -> Flags {
    Flags {
        writable: writable && prot.write,
        executable: prot.exec,
        user: true,
        ..Flags::READ_ONLY
    }
}

struct Inner {
    layout: Layout,
    /// Frames of pages made PROT_NONE after they were populated. Their
    /// page-table entries are cleared to zero rather than marked not
    /// present, so no not-present entry ever holds a real frame address
    /// (L1TF, SR-15), and the page cannot be read (F-0002). Raising the
    /// protection maps the frame back.
    parked: BTreeMap<u64, Frame>,
    account: Account,
    /// Frames charged for the layout's VMAs (ADR 0048), part of
    /// `account`.
    vma_frames: usize,
}

/// What one VMA takes on the kernel heap: the mapping and its share of the
/// tree's nodes (a B-tree node holds up to 11 and is at least half full),
/// with the allocator's slack. Twice the entry was measured too low (a
/// space of single-page mappings cost the system 1.3 times its charge);
/// three times covers it.
/// Charged to the space's compartment with its pages (ADR 0048): F-0011
/// capped the count at 65,530 a space, but that alone let a compartment
/// hold that many in each of its processes, whatever its memory limit.
const VMA_BYTES: usize = 3 * core::mem::size_of::<(u64, vm::Vma)>();

impl Inner {
    /// Charges the frames for the layout's VMAs and `extra` more (an
    /// operation about to split one), or gives back those no longer
    /// needed. False, changing nothing, if more do not fit.
    fn settle_vmas(&mut self, extra: usize) -> bool {
        let want = (self.layout.count() + extra)
            .saturating_mul(VMA_BYTES)
            .div_ceil(PAGE as usize);
        if want > self.vma_frames {
            if !self.account.charge(want - self.vma_frames) {
                return false;
            }
        } else {
            self.account.uncharge(self.vma_frames - want);
        }
        self.vma_frames = want;
        true
    }
}

/// One user address space, as two top-level tables:
/// - the kernel view (`root`), active while the kernel runs on behalf of
///   this process: user half plus the whole kernel;
/// - the user view (`user_root`), active while user code runs: the same
///   user half, and in the kernel half only the entry trampoline
///   (page-table isolation, SR-14).
///
/// The user half is shared: both tables point at the same lower-level
/// tables, and `sync_user_view` copies any new top-level entry across.
pub struct AddressSpace {
    root: Frame,
    user_root: Frame,
    /// Never reused, unlike the table frames (audit 2, A4).
    id: u64,
    inner: IrqMutex<Inner>,
}

/// Source of `AddressSpace::id`. 64 bits never wrap in practice.
static NEXT_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Why an address-space operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsError {
    Vm(VmError),
    OutOfMemory,
}

impl From<VmError> for AsError {
    fn from(error: VmError) -> Self {
        AsError::Vm(error)
    }
}

impl AddressSpace {
    /// An empty address space sharing the kernel's upper half.
    pub fn new() -> Result<Arc<AddressSpace>, AsError> {
        let kernel = kernel_root().ok_or(AsError::OutOfMemory)?;
        let root = memory::allocate_zeroed().ok_or(AsError::OutOfMemory)?;
        let mut tables = DirectMapTables;
        let upper: [u64; 256] = tables.table(kernel)[256..].try_into().expect("256 entries");
        tables.table(root)[256..].copy_from_slice(&upper);
        let Some(user_root) = memory::allocate_zeroed() else {
            let _ = memory::release(root);
            return Err(AsError::OutOfMemory);
        };
        tables.table(user_root)[511] = crate::arch::x86_64::paging::trampoline_pml4e();
        LIVE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Ok(Arc::new(AddressSpace {
            root,
            user_root,
            id: NEXT_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed),
            inner: IrqMutex::new(Inner {
                layout: Layout::new(),
                parked: BTreeMap::new(),
                account: Account {
                    frames: 0,
                    budget: None,
                },
                vma_frames: 0,
            }),
        }))
    }

    /// An identifier no other address space, past or future, has. The
    /// table addresses are not one: a freed table frame can be handed to
    /// the next address space.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Charges this space to `budget` from now on, starting with the frames
    /// it already holds (what the loader populated). Refused, with nothing
    /// changed, if they do not fit, or if a budget is already attached.
    pub fn attach_budget(&self, budget: Arc<Budget>) -> Result<(), AsError> {
        let mut inner = self.inner.lock();
        if inner.account.budget.is_some() || !budget.try_charge(inner.account.frames) {
            return Err(AsError::OutOfMemory);
        }
        inner.account.budget = Some(budget);
        Ok(())
    }

    /// Frames charged to this space (see `Account`).
    pub fn charged_frames(&self) -> usize {
        self.inner.lock().account.frames
    }

    /// The user view's top-level table (CR3 while user code runs).
    pub fn user_root(&self) -> Frame {
        self.user_root
    }

    /// Copies the user-half top-level entries into the user view. Called
    /// after any change that may have created a new top-level entry.
    fn sync_user_view(&self) {
        let mut tables = DirectMapTables;
        let lower: [u64; 256] = tables.table(self.root)[..256]
            .try_into()
            .expect("256 entries");
        tables.table(self.user_root)[..256].copy_from_slice(&lower);
    }

    /// Effective rights of `address` in the user view, if mapped there.
    pub fn user_view_flags(&self, address: u64) -> Option<Flags> {
        paging::translate(&mut DirectMapTables, self.user_root, address & !(PAGE - 1))
            .map(|t| t.flags)
    }

    /// Walks the user view (the page-table self-test for user tables).
    pub fn user_view_walk(
        &self,
        visit: impl FnMut(u64, paging::Translation),
    ) -> paging::WalkSummary {
        let _inner = self.inner.lock();
        paging::walk(&mut DirectMapTables, self.user_root, visit)
    }

    /// Physical address of the top-level table (for CR3).
    pub fn root(&self) -> Frame {
        self.root
    }

    /// Sets where mmap(NULL, ...) starts its top-down search (the
    /// randomized mmap base, SR-16).
    pub fn set_mmap_top(&self, top: u64) -> Result<(), AsError> {
        Ok(self.inner.lock().layout.set_mmap_top(top)?)
    }

    /// Adds a mapping (mmap). No memory is used until pages are touched.
    pub fn map(&self, placement: Placement, length: u64, prot: Prot) -> Result<u64, AsError> {
        self.map_backed(placement, length, prot, None)
    }

    /// Adds a private mapping of a file (mmap with a descriptor, P3-T7).
    /// Pages are read from the file through the installed `FileReader`
    /// when first touched, into private frames.
    pub fn map_file(
        &self,
        placement: Placement,
        length: u64,
        prot: Prot,
        backing: Backing,
    ) -> Result<u64, AsError> {
        self.map_backed(placement, length, prot, Some(backing))
    }

    fn map_backed(
        &self,
        placement: Placement,
        length: u64,
        prot: Prot,
        backing: Option<Backing>,
    ) -> Result<u64, AsError> {
        let mut inner = self.inner.lock();
        // A new mapping can split the one it lands in: room for two more.
        if !inner.settle_vmas(2) {
            return Err(AsError::OutOfMemory);
        }
        let mapped = inner.layout.map_backed(placement, length, prot, backing);
        inner.settle_vmas(0);
        let (start, replaced) = mapped?;
        for (from, to) in replaced {
            self.unmap_pages(&mut inner, from, to);
        }
        let changes = inner.layout.take_object_changes();
        let released = inner.layout.take_released();
        drop(inner);
        report_released(released);
        report_objects(changes);
        Ok(start)
    }

    /// Removes a range (munmap) and frees its pages.
    pub fn unmap(&self, start: u64, length: u64) -> Result<(), AsError> {
        let mut inner = self.inner.lock();
        // Unmapping the middle of a mapping splits it in two (munmap(2):
        // ENOMEM when that would pass the limit on mappings).
        if !inner.settle_vmas(1) {
            return Err(AsError::OutOfMemory);
        }
        let unmapped = inner.layout.unmap(start, length);
        inner.settle_vmas(0);
        for (from, to) in unmapped? {
            self.unmap_pages(&mut inner, from, to);
        }
        let changes = inner.layout.take_object_changes();
        let released = inner.layout.take_released();
        drop(inner);
        report_released(released);
        report_objects(changes);
        Ok(())
    }

    /// Changes protection (mprotect). Pages already present get the new
    /// rights; copy-on-write pages stay read-only until written.
    pub fn protect(&self, start: u64, length: u64, prot: Prot) -> Result<(), AsError> {
        let mut inner = self.inner.lock();
        let none = prot == Prot::NONE;
        // Protecting the middle of a mapping splits it in three.
        if !inner.settle_vmas(2) {
            return Err(AsError::OutOfMemory);
        }
        let changed = inner.layout.protect(start, length, prot);
        inner.settle_vmas(0);
        // Only present pages and parked frames are visited, never every
        // page of the range: a range can be terabytes (a reservation).
        for (from, to) in changed? {
            // A shared file page is writable whoever else maps it; a
            // private one only if no one else does (copy-on-write).
            let file_shared = inner
                .layout
                .find(from)
                .and_then(|v| v.backing)
                .is_some_and(|b| b.shared);
            let mut at = from;
            while let Some(page) =
                paging::next_present_small(&mut DirectMapTables, self.root, at, to)
            {
                at = page + PAGE;
                if none {
                    // Take the frame out of the page tables entirely.
                    if let Some(phys) = paging::unmap_small(&mut DirectMapTables, self.root, page) {
                        cpu::invalidate_page(page);
                        inner.parked.insert(page, Frame::containing(phys));
                    }
                } else if let Some(t) = paging::translate(&mut DirectMapTables, self.root, page) {
                    let exclusive =
                        file_shared || memory::references(Frame::containing(t.phys)) == 1;
                    let _ = paging::replace_small(
                        &mut DirectMapTables,
                        self.root,
                        page,
                        t.phys,
                        user_flags(prot, exclusive),
                    );
                    cpu::invalidate_page(page);
                }
            }
            if none {
                continue;
            }
            // Parked PROT_NONE frames in the range get mapped again.
            let parked: alloc::vec::Vec<u64> = inner
                .parked
                .range(from..to)
                .map(|(&page, _)| page)
                .collect();
            for page in parked {
                let Some(frame) = inner.parked.remove(&page) else {
                    continue;
                };
                let exclusive = file_shared || memory::references(frame) == 1;
                let mapped = paging::map(
                    &mut UserTables(DirectMapTables, &mut inner.account),
                    self.root,
                    page,
                    frame.address(),
                    PageSize::Small,
                    user_flags(prot, exclusive),
                );
                if mapped.is_err() {
                    // Only possible when a page table cannot be
                    // allocated: keep the data parked and report it.
                    inner.parked.insert(page, frame);
                    return Err(AsError::OutOfMemory);
                }
            }
        }
        self.sync_user_view();
        // A split notes its parts released; their pages stay mapped, so
        // nothing is freed, but the notes must not wait for a later call.
        let released = inner.layout.take_released();
        drop(inner);
        report_released(released);
        Ok(())
    }

    /// Frees every page in `[from, to)`. Visits only present pages and
    /// parked frames (the range can be terabytes; found by the fuzzer).
    fn unmap_pages(&self, inner: &mut Inner, from: u64, to: u64) {
        let mut at = from;
        while let Some(page) = paging::next_present_small(&mut DirectMapTables, self.root, at, to) {
            at = page + PAGE;
            if let Some(phys) = paging::unmap_small(&mut DirectMapTables, self.root, page) {
                cpu::invalidate_page(page);
                let _ = memory::release(Frame::containing(phys));
                inner.account.uncharge(1);
            }
        }
        let parked: alloc::vec::Vec<u64> = inner
            .parked
            .range(from..to)
            .map(|(&page, _)| page)
            .collect();
        for page in parked {
            if let Some(frame) = inner.parked.remove(&page) {
                let _ = memory::release(frame);
                inner.account.uncharge(1);
            }
        }
    }

    /// Resolves a fault at `address`; returns whether the access can now
    /// be retried. A cached file page the fault gave up is reported once
    /// the lock is released (review 3, finding 2).
    fn resolve_fault(&self, address: u64, error_code: u64) -> bool {
        let mut inner = self.inner.lock();
        let resolved = self.resolve_fault_in(&mut inner, address, error_code);
        let released = inner.layout.take_released();
        drop(inner);
        report_released(released);
        resolved
    }

    fn resolve_fault_in(&self, inner: &mut Inner, address: u64, error_code: u64) -> bool {
        let page = address & !(PAGE - 1);
        let action = vm::classify_fault(
            &inner.layout,
            address,
            error_code & page_fault::WRITE != 0,
            error_code & page_fault::INSTRUCTION_FETCH != 0,
            error_code & page_fault::PRESENT != 0,
        );
        match action {
            FaultAction::Violation => false,
            FaultAction::DemandZero(prot) => self.populate(inner, page, prot, None),
            FaultAction::FromFile {
                prot,
                object,
                offset,
            } => self.populate(inner, page, prot, Some((object, offset))),
            FaultAction::Shared {
                prot,
                object,
                offset,
            } => self.map_shared(inner, page, prot, object, offset),
            FaultAction::PrivateCached {
                prot,
                object,
                offset,
            } => self.map_file_page(inner, page, user_flags(prot, false), object, offset),
            FaultAction::CopyOnWrite(prot) => {
                let Some(old) = paging::translate(&mut DirectMapTables, self.root, page) else {
                    return false;
                };
                let old_frame = Frame::containing(old.phys);
                let target = if memory::references(old_frame) == 1 {
                    // Last user: take the page over.
                    old_frame
                } else {
                    let Some(copy) = memory::allocate_zeroed_user() else {
                        return false;
                    };
                    if memory::copy_frame(old_frame, copy).is_err() {
                        let _ = memory::release(copy);
                        return false;
                    }
                    let _ = memory::release(old_frame);
                    // The page of a private file mapping was the cache's
                    // frame until now: it may be mapped nowhere else.
                    if let Some(vma) = inner.layout.find(page)
                        && let Some(b) = vma.backing
                    {
                        inner
                            .layout
                            .note_released(b.object, b.offset + (page - vma.start));
                    }
                    copy
                };
                let replaced = paging::replace_small(
                    &mut DirectMapTables,
                    self.root,
                    page,
                    target.address(),
                    user_flags(prot, true),
                );
                cpu::invalidate_page(page);
                replaced.is_ok()
            }
        }
    }

    /// Maps a fresh page at `page`: zeroed, or holding the file's bytes from
    /// `file` = (object, offset). Charged to the account first: over the
    /// compartment's memory limit the fault cannot be resolved, as when
    /// memory runs out (a user access ends the thread, a kernel copy
    /// returns EFAULT). A file page that starts at or past the end of the
    /// file cannot be resolved either: Linux sends SIGBUS there (mmap(2)),
    /// and until signals arrive (P3-T6) the fault ends the thread.
    fn populate(&self, inner: &mut Inner, page: u64, prot: Prot, file: Option<(u64, u64)>) -> bool {
        // Read the file before taking a frame: a page past the end costs
        // nothing.
        let mut contents = [0u8; 4096];
        let filled = match file {
            None => 0,
            Some((object, offset)) => {
                let reader = *FILE_READER.lock();
                match reader.and_then(|read| read(object, offset, &mut contents)) {
                    Some(n) => n.min(contents.len()),
                    None => return false,
                }
            }
        };
        if !inner.account.charge(1) {
            return false;
        }
        let Some(frame) = memory::allocate_zeroed_user() else {
            inner.account.uncharge(1);
            return false;
        };
        if filled > 0 && memory::fill_frame(frame, &contents[..filled]).is_err() {
            let _ = memory::release(frame);
            inner.account.uncharge(1);
            return false;
        }
        let mapped = paging::map(
            &mut UserTables(DirectMapTables, &mut inner.account),
            self.root,
            page,
            frame.address(),
            PageSize::Small,
            user_flags(prot, true),
        );
        if mapped.is_err() {
            let _ = memory::release(frame);
            inner.account.uncharge(1);
        }
        self.sync_user_view();
        // AlreadyMapped means another path mapped it first: retry.
        matches!(mapped, Ok(()) | Err(paging::MapError::AlreadyMapped))
    }

    /// Maps the shared frame of `object` at `offset` at `page` (ADR 0021),
    /// or, if the page is present (a write to it while it was mapped
    /// read-only), gives it the VMA's rights: a shared page is never
    /// copied. Charged one frame, as any present page.
    fn map_shared(
        &self,
        inner: &mut Inner,
        page: u64,
        prot: Prot,
        object: u64,
        offset: u64,
    ) -> bool {
        if let Some(t) = paging::translate(&mut DirectMapTables, self.root, page) {
            let replaced = paging::replace_small(
                &mut DirectMapTables,
                self.root,
                page,
                t.phys,
                user_flags(prot, true),
            );
            cpu::invalidate_page(page);
            return replaced.is_ok();
        }
        self.map_file_page(inner, page, user_flags(prot, true), object, offset)
    }

    /// Maps the file's own frame for `offset` (the cache's, made on first
    /// use) at `page` with `flags`, charged to this address space like any
    /// page it maps. A shared mapping maps it with its rights; a private
    /// one read-only (`PrivateCached`), so it shows the file's later
    /// changes until its first write copies it (`CopyOnWrite`: the cache's
    /// own reference means the frame is never taken over while cached),
    /// as Linux maps the page cache's page into a private mapping until
    /// then. The cache keeps the frame while any address space maps the
    /// file, shared or private (`object_mapped`).
    fn map_file_page(
        &self,
        inner: &mut Inner,
        page: u64,
        flags: Flags,
        object: u64,
        offset: u64,
    ) -> bool {
        // Charged first: a fault refused at the memory limit must not
        // leave a frame in the cache that no one pays for (review 3,
        // finding 2).
        if !inner.account.charge(1) {
            return false;
        }
        // Referenced for this mapping already (`shared_frame`).
        let Some(frame) = shared_frame(object, offset) else {
            inner.account.uncharge(1);
            return false;
        };
        let mapped = paging::map(
            &mut UserTables(DirectMapTables, &mut inner.account),
            self.root,
            page,
            frame.address(),
            PageSize::Small,
            flags,
        );
        if mapped.is_err() {
            let _ = memory::release(frame);
            inner.account.uncharge(1);
            // The cache's frame may now be mapped nowhere.
            inner.layout.note_released(object, offset);
        }
        self.sync_user_view();
        matches!(mapped, Ok(()) | Err(paging::MapError::AlreadyMapped))
    }

    /// A copy of this address space in which every present page is shared
    /// copy-on-write (for fork), except pages of shared file mappings,
    /// which both copies keep mapping with their rights (fork(2): "the
    /// child inherits ... memory mappings"; MAP_SHARED ones stay shared). Both copies lose write access to shared
    /// pages until they write.
    pub fn duplicate(&self) -> Result<Arc<AddressSpace>, AsError> {
        let child = AddressSpace::new()?;
        let inner = self.inner.lock();
        let mut child_inner = child.inner.lock();
        // The child gets the layout only once every page is copied: if the
        // copy fails, the child is dropped with an empty layout, so it
        // reports no file it never reported mapping.
        let mut leaves = alloc::vec::Vec::new();
        paging::walk(&mut DirectMapTables, self.root, |virt, t| {
            if virt < vm::USER_END && t.size == PageSize::Small {
                leaves.push((virt, t.phys));
            }
        });
        for (virt, phys) in leaves {
            let Some(vma) = inner.layout.find(virt) else {
                continue;
            };
            let frame = Frame::containing(phys);
            if !child_inner.account.charge(1) {
                return Err(AsError::OutOfMemory);
            }
            if memory::retain(frame).is_err() {
                child_inner.account.uncharge(1);
                return Err(AsError::OutOfMemory);
            }
            let file_shared = vma.backing.is_some_and(|b| b.shared);
            let shared = user_flags(vma.prot, file_shared);
            if paging::map(
                &mut UserTables(DirectMapTables, &mut child_inner.account),
                child.root,
                virt,
                phys,
                PageSize::Small,
                shared,
            )
            .is_err()
            {
                // Give back the reference taken above (audit 2, A7.3).
                let _ = memory::release(frame);
                child_inner.account.uncharge(1);
                return Err(AsError::OutOfMemory);
            }
            if !file_shared {
                let _ = paging::replace_small(&mut DirectMapTables, self.root, virt, phys, shared);
                cpu::invalidate_page(virt);
            }
        }
        // Parked (PROT_NONE) pages are shared the same way: the child
        // parks the same frame, and whichever side raises the protection
        // first sees a shared frame and gets it read-only (copy on write).
        for (&page, &frame) in &inner.parked {
            if !child_inner.account.charge(1) {
                return Err(AsError::OutOfMemory);
            }
            if memory::retain(frame).is_err() {
                child_inner.account.uncharge(1);
                return Err(AsError::OutOfMemory);
            }
            child_inner.parked.insert(page, frame);
        }
        child_inner.layout = inner.layout.clone();
        // The copy's VMAs are the child's to hold (ADR 0048).
        if !child_inner.settle_vmas(0) {
            child_inner.layout = Layout::new();
            return Err(AsError::OutOfMemory);
        }
        // The copy maps the same files.
        let objects: alloc::vec::Vec<(u64, bool)> = child_inner
            .layout
            .objects()
            .map(|object| (object, true))
            .collect();
        drop(child_inner);
        drop(inner);
        report_objects(objects);
        child.sync_user_view();
        Ok(child)
    }

    /// Whether a mapping covers `address` (whatever its protection): a
    /// fault there is an access error, SEGV_ACCERR, and elsewhere a
    /// missing mapping, SEGV_MAPERR (Linux `arch/x86/mm/fault.c`,
    /// bad_area and access_error).
    pub fn is_mapped(&self, address: u64) -> bool {
        self.inner.lock().layout.find(address).is_some()
    }

    /// Bytes of user address space covered by mappings (reserved or not).
    pub fn mapped_bytes(&self) -> u64 {
        self.inner
            .lock()
            .layout
            .vmas()
            .map(|v| v.end - v.start)
            .sum()
    }

    /// Bytes of user memory currently backed by frames.
    pub fn resident_bytes(&self) -> u64 {
        let inner = self.inner.lock();
        let mut bytes = inner.parked.len() as u64 * PAGE;
        paging::walk(&mut DirectMapTables, self.root, |virt, t| {
            if virt < vm::USER_END {
                bytes += t.size.bytes();
            }
        });
        bytes
    }

    /// Effective rights of the user page at `address`, if present.
    pub fn page_flags(&self, address: u64) -> Option<Flags> {
        let _inner = self.inner.lock();
        paging::translate(&mut DirectMapTables, self.root, address & !(PAGE - 1)).map(|t| t.flags)
    }
}

/// Address spaces alive right now (leak checks).
static LIVE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn live_address_spaces() -> u64 {
    LIVE.load(core::sync::atomic::Ordering::Relaxed)
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
        // Every file it maps is no longer mapped by it: reported once its
        // pages are freed below, as `unmap` does. Reported first, the
        // write-back found each shared page still held by this space's
        // page tables and left it cached, charged to no one, with the
        // file's own bytes old (Phase 4 audit, J1: a program copied through
        // a mapping by a process that then exited could not be executed).
        let objects: alloc::vec::Vec<(u64, bool)> = self
            .inner
            .lock()
            .layout
            .objects()
            .map(|object| (object, false))
            .collect();
        let mut inner = self.inner.lock();
        for (_, frame) in core::mem::take(&mut inner.parked) {
            let _ = memory::release(frame);
        }
        // Everything the space held is freed below: give it all back.
        let frames = inner.account.frames;
        inner.account.uncharge(frames);
        drop(inner);
        // Each frame is freed as the walk reaches it; nothing is collected,
        // so tearing down a large process allocates nothing (audit 3, C2).
        paging::clear_user_half(&mut DirectMapTables, self.root, |item| {
            let frame = match item {
                paging::Cleared::Leaf(phys) => Frame::containing(phys),
                paging::Cleared::Table(table) => table,
            };
            let _ = memory::release(frame);
        });
        let _ = memory::release(self.root);
        // The user view shares the (now freed) lower-level tables and the
        // permanent trampoline entry; only its own top-level frame is freed.
        let _ = memory::release(self.user_root);
        // No lock held: the report may run a write-back, which takes the
        // filesystem's and the cache's.
        report_objects(objects);
    }
}

/// The address space the CPU is using, if any. Single CPU for now (D8);
/// per-thread with user mode (P1-T10).
static CURRENT: IrqMutex<Option<Arc<AddressSpace>>> = IrqMutex::new(None);

/// Sets the address space page faults resolve against. Called by the
/// scheduler on every switch.
pub(crate) fn set_current(space: Option<Arc<AddressSpace>>) {
    *CURRENT.lock() = space;
}

/// Runs `f` with `space` active (CR3 switched), then switches back to the
/// kernel tables. Used by kernel threads (and self-tests) to work in
/// another address space.
pub fn with_address_space<R>(space: &Arc<AddressSpace>, f: impl FnOnce() -> R) -> R {
    // The space becomes the thread's own for the duration, so a context
    // switch in the middle restores it instead of the thread's usual
    // tables; afterwards whatever was there before comes back (the
    // kernel's tables for a kernel thread, the process's own space for a
    // thread in a system call).
    let previous = crate::sched::swap_space(Some(space.clone()));
    let result = f();
    crate::sched::swap_space(previous);
    result
}

// ---- Checked user copies --------------------------------------------------

/// Error returned for any bad user pointer (EFAULT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault;

static SMAP: AtomicBool = AtomicBool::new(false);

/// Records whether SMAP is on, so the copy routine knows whether it may
/// (and must) use STAC/CLAC. Called by paging setup.
pub fn set_smap_enabled(enabled: bool) {
    SMAP.store(enabled, Ordering::Relaxed);
}

// Assembly reasoning (spec section 1, rule 4)
//
// keel_user_copy_smap(dst = rdi, src = rsi, len = rdx) -> rax
// keel_user_copy_plain(...)   (same without STAC/CLAC, for CPUs without
//                              SMAP, where STAC raises #UD: SDM Vol. 2B
//                              "STAC", exceptions)
//   Entry state: System V call; DF = 0 (ABI); interrupts in any state.
//     The caller has checked that the user side of [dst/src, +len) lies in
//     the user half and the kernel side is a valid kernel buffer.
//   1. `stac` sets RFLAGS.AC, allowing supervisor access to user pages
//      while CR4.SMAP = 1 (SDM Vol. 2B "STAC").
//   2. `mov rcx, rdx; rep movsb` copies len bytes from [rsi] to [rdi].
//      If a byte faults, the CPU leaves RSI, RDI and RCX describing the
//      remaining work and RIP pointing at `rep movsb` (SDM Vol. 2B "REP"),
//      so the page-fault handler can map the page and simply return, or
//      redirect RIP to the fixup label.
//   3. `clac` clears AC again; `xor eax, eax` returns 0.
//   Fixup (reached only by the page-fault handler moving RIP there): clear
//   AC and return 1.
//   Exit state: rax = 0 or 1; rcx, rsi, rdi clobbered (caller-saved);
//   RFLAGS.AC = 0 in both paths.
core::arch::global_asm!(
    r#"
    .pushsection .text, "ax", @progbits
    .global keel_user_copy_smap
    .global keel_user_copy_smap_fault
    .global keel_user_copy_smap_fixup
    keel_user_copy_smap:
        stac
        mov rcx, rdx
    keel_user_copy_smap_fault:
        rep movsb
        clac
        xor eax, eax
        ret
    keel_user_copy_smap_fixup:
        clac
        mov eax, 1
        ret

    .global keel_user_copy_plain
    .global keel_user_copy_plain_fault
    .global keel_user_copy_plain_fixup
    keel_user_copy_plain:
        mov rcx, rdx
    keel_user_copy_plain_fault:
        rep movsb
        xor eax, eax
        ret
    keel_user_copy_plain_fixup:
        mov eax, 1
        ret
    .popsection
    "#
);

unsafe extern "C" {
    fn keel_user_copy_smap(dst: *mut u8, src: *const u8, len: usize) -> u64;
    fn keel_user_copy_plain(dst: *mut u8, src: *const u8, len: usize) -> u64;
    static keel_user_copy_smap_fault: u8;
    static keel_user_copy_smap_fixup: u8;
    static keel_user_copy_plain_fault: u8;
    static keel_user_copy_plain_fixup: u8;
}

/// The fixup address for a fault at `rip` inside a user-copy routine.
fn copy_fixup(rip: u64) -> Option<u64> {
    if rip == &raw const keel_user_copy_smap_fault as u64 {
        Some(&raw const keel_user_copy_smap_fixup as u64)
    } else if rip == &raw const keel_user_copy_plain_fault as u64 {
        Some(&raw const keel_user_copy_plain_fixup as u64)
    } else {
        None
    }
}

/// Whether `[address, address + length)` lies inside the user half.
/// Checked arithmetic: a range that wraps is rejected (SR-19).
pub fn user_range_ok(address: u64, length: usize) -> bool {
    address
        .checked_add(length as u64)
        .is_some_and(|end| address >= vm::USER_START && end <= vm::USER_END)
}

/// A copy of no bytes touches nothing: it succeeds for any address in the
/// user half, mapped or not, as Linux's `access_ok(ptr, 0)` checks only
/// `valid_user_address(ptr)` (`arch/x86/include/asm/uaccess_64.h`). So
/// poll(2) of no entries at a dangling pointer is not EFAULT.
fn empty_copy(address: u64) -> Result<(), Fault> {
    if address < vm::USER_END {
        Ok(())
    } else {
        Err(Fault)
    }
}

fn copy(dst: *mut u8, src: *const u8, len: usize) -> Result<(), Fault> {
    if len == 0 {
        return Ok(());
    }
    // SAFETY: the callers check the user side against the user half and
    // pass a kernel slice of exactly `len` bytes for the other side. A
    // fault on the user side is handled by the page-fault handler (demand
    // paging) or turned into a return value of 1 via the fixup.
    let failed = unsafe {
        if SMAP.load(Ordering::Relaxed) {
            keel_user_copy_smap(dst, src, len)
        } else {
            keel_user_copy_plain(dst, src, len)
        }
    };
    if failed == 0 { Ok(()) } else { Err(Fault) }
}

/// Copies `data` to user address `dst` in the active address space.
pub fn copy_to_user(dst: u64, data: &[u8]) -> Result<(), Fault> {
    if data.is_empty() {
        return empty_copy(dst);
    }
    if !user_range_ok(dst, data.len()) {
        return Err(Fault);
    }
    copy(dst as *mut u8, data.as_ptr(), data.len())
}

/// Copies from user address `src` in the active address space into `buf`.
pub fn copy_from_user(buf: &mut [u8], src: u64) -> Result<(), Fault> {
    if buf.is_empty() {
        return empty_copy(src);
    }
    if !user_range_ok(src, buf.len()) {
        return Err(Fault);
    }
    copy(buf.as_mut_ptr(), src as *const u8, buf.len())
}

// ---- Page-fault entry ------------------------------------------------------

/// Called for every #PF. Returns true if the fault was handled (the
/// faulting instruction may be retried, or RIP was moved to a fixup).
pub(crate) fn handle_page_fault(frame: &mut TrapFrame, address: u64) -> bool {
    let from_user = frame.cs & 3 == 3;
    let fixup = if from_user {
        None
    } else {
        copy_fixup(frame.rip)
    };
    // Kernel-mode faults on user addresses are only legitimate inside the
    // copy routines; anything else is a kernel bug and stays fatal.
    if !from_user && fixup.is_none() {
        return false;
    }
    if address < vm::USER_END {
        let space = CURRENT.lock().clone();
        if let Some(space) = space
            && space.resolve_fault(address, frame.error_code)
        {
            return true;
        }
    }
    match fixup {
        Some(target) => {
            frame.rip = target;
            true
        }
        // User-mode faults become signals with user mode (P1-T10).
        None => false,
    }
}
