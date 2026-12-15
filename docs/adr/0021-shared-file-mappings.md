# ADR 0021: Shared file mappings and ftruncate

Status: accepted (Phase 3, P3-T7 second part, without `mremap` and
shared anonymous memory). Extends ADR 0016 (private file mappings).

## Context

Wine's server shares memory with its clients through files. The trace
(`docs/syscall-inventory.md`) shows 15 `MAP_SHARED` file mappings, by
wineserver and by the clients it sends descriptors to. The pattern is:

1. wineserver opens a new file with `O_CREAT | O_EXCL`, unlinks it and
   sizes it with `ftruncate` (24 calls);
2. it maps the file shared;
3. it sends the descriptor over a Unix socket (`SCM_RIGHTS`);
4. each client maps it shared, often `MAP_FIXED` (the user shared data
   page at 0x7ffe0000).

Both sides must see each other's stores. tmpfs keeps a file's data as a
copy-on-write byte vector (`vfs::Fs`, ADR 0012), which nothing can map
directly. The trace never calls `mremap`, and maps no shared anonymous
memory.

## Decision

1. **A shared page cache** in the hardware layer (`vm::SHARED_PAGES`),
   keyed by (file, page offset).
   - **Filling it.** The first fault of a shared mapping on a page makes
     the page's frame from the file's bytes (zero past the end of the
     file). Every later shared mapping of that page, in any process,
     maps the same frame.
   - **Never copied.** Shared pages are not copy-on-write:
     - `fork` gives the child the same frame with the same rights and
       leaves the parent's writable;
     - `mprotect` makes them writable whoever else maps them;
     - a write fault on a present shared page only raises its rights.
   - **References.** The cache holds one reference to each frame, and
     each mapping another.
   - **Accounting.** Each mapping charges its address space one frame
     per present page, as for any page, so a compartment's memory limit
     still bounds what it maps. The cached frames themselves are the
     file's data, bounded by its size and so by the tmpfs limits and its
     owner's quota. They are not charged a second time.
   - **Written back when nothing maps the file** (since the second Phase
     3 audit, G7). Once no address space maps a file, its cached pages'
     bytes go back into the file and the frames are freed
     (`vm::shared_write_back`, called from `fs::object_mapped` when its
     count of mapping address spaces reaches 0). Before, the frames stayed
     until the file shrank or went, charged to no compartment: up to the
     file's size beside the file's own bytes. A page a new mapping holds
     meanwhile (a reference beyond the cache's) stays, charged to it.
   - **Each page in one step** (since the third Phase 3 audit, H1). The
     first write-back read each frame after dropping the cache's lock,
     holding no reference to it: a second write-back of the same file
     could free the frame meanwhile, and whoever was given it next had
     their memory written into the file. Now, for each page and inside
     the filesystem's lock, the cache's lock is taken, the page is
     checked (still cached, no mapping holding it), read and removed,
     and its bytes are written into the file before the filesystem's lock
     is let go. A fault takes its reference to a cached frame under the
     cache's lock too (`shared_frame`), and a lost race to insert a page
     uses the one already cached. `read(2)`, `write(2)` and the fault
     path's file read update or overlay the cached pages inside the
     filesystem's lock, so the file and its pages change together.
   - **On exit too** (since the fourth Phase 3 audit, J1). An address
     space that goes (a process's exit, or `execve`) used to report that
     it no longer mapped its files before freeing its pages, so the
     write-back found each page still held by it and left it cached: the
     file kept its old bytes for every reader that does not overlay the
     cache (`execve`, the loader, copy-up), and the pages were charged to
     no one. It now frees its pages first and reports after, as `munmap`
     does. A page whose bytes cannot be written into the file goes back
     into the cache instead of being lost (`WriteBackPage::put_back`);
     with nothing cached for unmapped files, that should no longer
     happen, but a frozen image's file would otherwise lose them.
2. **Coherence with read(2) and write(2).** The cached frames hold the
   file's newest bytes:
   - `read` and `pread` copy cached pages over what tmpfs returns;
   - `write` updates the cached pages it covers as well as tmpfs;
   - a private mapping's page, filled when first touched, takes the
     cached bytes too.

   Not covered: `execve` and the ELF loader still read tmpfs's bytes,
   so they do not see stores made only through a shared mapping.
3. **Truncation.** `ftruncate`, and `O_TRUNC` at open, drop cached pages
   wholly past the new end. In the page that holds the new end, the
   bytes past it become zero, so a file grown again reads zeros there,
   in the file and through its mappings, as on Linux. A mapping that
   already has a dropped page keeps its frame until it unmaps it, where
   Linux unmaps it (a later access is SIGBUS). The page is no longer the
   file's, so no other process sees stores to it.
4. **Rights**, as Linux's `do_mmap` (`mm/mmap.c`):
   - Any file mapping needs a handle open for reading (EACCES).
   - A shared mapping with `PROT_WRITE` needs one open for writing
     (EACCES).
   - A shared mapping of a read-only handle can never be made writable:
     Linux clears `VM_MAYWRITE`, and Keel records `may_write` in the
     mapping's `Backing`, so `mprotect` adding `PROT_WRITE` is EACCES.
   - Private mappings of read-only handles stay writable, since their
     copies are private.
   - Shared and private mappings of one file never merge.
5. **The flags.**
   - `MAP_SHARED` and `MAP_SHARED_VALIDATE` are the same here: unknown
     flags are refused for both (SR-10).
   - `MAP_SHARED | MAP_ANONYMOUS` and shared `/dev/zero` are EINVAL for
     now.
6. **`ftruncate`** as `do_sys_ftruncate` and `do_ftruncate`
   (`fs/open.c`): a negative length EINVAL, no handle EBADF, and EINVAL
   for something that is not a regular file or a handle not open for
   writing. Growth is charged to the compartment's tmpfs quota (ENOSPC),
   as a write is.
7. **`/tmp`** is created at boot. hier(7) lists it as the directory for
   temporary files, following FHS 3.0. Its mode is 1777 (world-writable,
   sticky), as `stat /tmp` shows on the Linux host the tests run on;
   Keel stores the mode but checks no permissions yet. Wine keeps its
   server directory there.

## Not yet covered

- **`mremap`** (not in the trace).
- **Shared anonymous memory** (`MAP_SHARED | MAP_ANONYMOUS`). Its pages
  belong to no file. Freeing them needs a count of the mappings that
  share them, across splits and `fork`.
- **Unmapping truncated pages from other mappings.** This needs a
  reverse map from frames to the mappings that hold them.
- **`msync`.** tmpfs has no backing store, so Linux's `msync` does
  nothing for it either.
- **Dropping a deleted file's pages.** When `unlink` arrives (P3-T8),
  deleting the last name of a file must drop its cached pages
  (`shared_forget`). Until then the pages stay as long as the file does.

## Evidence

- **Host tests** (`keel_core::vm`):
  - a read-only handle's shared mapping refuses `PROT_WRITE` at map and
    at protect;
  - a private one does not;
  - faults in a shared mapping, present or not, are `Shared` with the
    right file offset, never copy-on-write;
  - shared and private mappings of one file stay apart.
- **`exec.shared_mappings` (phase 3) and `host.sharemap`:**
  `user/tests/sharemap` makes 31 checks, which pass under Linux and on
  Keel:
  - `ftruncate` sizing a file in `/tmp`, and its EINVAL cases;
  - stores through a shared mapping seen by `pread`, and `write`s seen
    through the mapping;
  - two mappings of one page aliasing;
  - a private mapping first read after a shared store seeing it, and
    keeping its own store private;
  - a forked child and its parent seeing each other's stores through
    the inherited mapping, and the file seeing the child's;
  - EACCES for `PROT_WRITE` from a read-only descriptor, at `mmap` and
    at `mprotect`;
  - a shared mapping made read-only and then writable again;
  - shrinking and regrowing zeroing the cut part of a page, in the file
    and through the mapping.

  The kernel then drops the cached pages of the file the program left in
  `/tmp`, and every frame and process must be back.
- **Mutations**, each of which makes it fail (the check that fails in
  brackets):
  - `read` that ignores the shared pages (7);
  - `write` that does not reach already-mapped pages (8; before check 8
    first touched the page through the mapping, this mutant passed);
  - a private page first touched without the shared stores (12);
  - shared faults treated as private ones (7);
  - `mprotect` ignoring `may_write` (21);
  - `ftruncate` on a read-only descriptor (4);
  - truncation that leaves the cut part of a page (27).
  - One mutant passes and is equivalent: `fork` write-protecting shared
    pages. The first write in either process faults, and since the
    mapping is shared the fault only raises the page's rights, never
    copies it.

## Consequences

- wineserver's shared memory can work once Unix sockets carry
  descriptors (P3-T11) and `unlink` exists (P3-T8).
- Every `read` and `write` of a regular file now also looks up the
  shared page cache: one lock and a range lookup.

## Amended: a cached page lives only while it is mapped (F-0031, 2026-12-15)

The Phase 3 independent review (finding 2) found cached pages left
charged to no one: a page stayed in the cache while any address space
mapped any part of its file, and a fault refused at the memory limit had
already made its frame. Now every cached page is mapped somewhere, and
each address space that maps it is charged for it:
- a fault charges before it makes the cached frame;
- whenever a mapping of part of a file goes (munmap, MAP_FIXED, a split,
  teardown, or a copy-on-write fault giving up the cached frame), that
  part's cached pages that no address space maps are written back and
  freed (`shared_write_back_range`, through the VM's release hook), as
  the whole file's were only once its last mapping went.
`compartment.cache_charged` covers each route; `docs/SECURITY-FINDINGS.md`,
F-0031.

## Amended: private pages share the cached frame (2026-12-07)

Decision 2's private-page point changes with ADR 0056: a private
mapping's page, first read or fetched, now maps the cached frame itself,
read-only, instead of a copy of its bytes, so it keeps seeing later
stores through shared mappings and `write(2)` until it is written, as on
Linux. `sharemap` checks 32-38 test this.
