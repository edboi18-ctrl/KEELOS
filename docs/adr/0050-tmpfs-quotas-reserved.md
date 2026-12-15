# ADR 0050: tmpfs quotas are reserved from the shared tmpfs

Status: accepted (second Phase 3 audit, G6). Extends ADR 0014 (tmpfs
quotas) and ADR 0040 (compartment creation).

## Context

- **One tmpfs.** Every compartment's files, and the system tree, are in
  one tmpfs, capped at 256 MiB of file data (`TMPFS_LIMIT`) and 65,536
  nodes (`NODE_LIMIT`, F-0011).
- **Quotas overcommitted it.** Each compartment's own use is capped by
  its quota (ADR 0014), but nothing bounded their sum. The launch ceiling
  keel-init gives keel-launch allowed one compartment the whole 256 MiB,
  and the manifest default is 64 MiB, so one compartment at the ceiling,
  or four default ones, could fill the tmpfs. Then every other
  compartment's writes, and the system tree's, were ENOSPC: interference
  between compartments, which P3-S4 is meant to prevent.
- **Found by** the second Phase 3 audit (`docs/PHASE3-AUDIT-2.md`, G6),
  by reading; not measured there.

Linux gives each tmpfs mount its own `size=` and `nr_inodes=`
(`Documentation/filesystems/tmpfs.rst`, v6.12), and lets mounts together
overcommit memory; that file warns that "If you oversize your tmpfs
instances the machine will deadlock". Keel has one tmpfs, so a
compartment's quota is its share of it.

## Decision

- **Reserved at creation.** Creating a compartment reserves its tmpfs
  quota (bytes and nodes) from the shared tmpfs, and its compartment
  gives the reservation back when it is dropped
  (`keel_core::compartment::TmpfsShares`, `Share`).
- **Refused if it does not fit:** `compartment_create` is ENOSPC.
- **The system tree's share:** compartments may reserve at most the
  tmpfs less 32 MiB and 4,096 nodes (`SYSTEM_TMPFS_BYTES`,
  `SYSTEM_TMPFS_NODES`), so 224 MiB and 61,440 nodes, which keel-init's
  launch ceiling now matches.
- **What it guarantees:** the reserved quotas never add up past the
  tmpfs, so each compartment can always fill its own quota, whatever the
  others hold, and the system tree always has its share.
- **Unlimited quotas reserve nothing.** Only a factory with no tmpfs
  ceiling can make such a compartment, and only the system compartment's
  own programs hold one; they can write without limit themselves. The
  kernel's own test compartments are of this kind.

### The cost

With the default quota (32 MiB since 2026-12-02; 64 MiB before, see
below), seven compartments fit at once. A manifest asking for less fits
more. Raising `TMPFS_LIMIT` makes room for
more, at the cost of memory headroom on the 8 GB target: tmpfs data is
RAM, outside every compartment's memory limit (ADR 0048, "Not yet
covered"). The owner chose strict reservation over that trade
(2026-11-30).

### Amended: the quota belongs to the tree (third Phase 3 audit, H2)

- **The hole.** A private root (ADR 0046, `writable = "private"`) keeps
  its files from one launch to the next, but each launch's compartment
  had a fresh quota and gave its reservation back when it ended. So each
  launch could add another whole quota of files: three 8 MiB launches
  left 24 MiB in one tree with nothing reserved for it.
- **Now** the quota and its reservation are kept with the tree, by its
  root node, for as long as the tree exists (`TREES` in
  `keel-linux-abi`'s `compartment.rs`):
  - every compartment made over the tree charges its files to that one
    quota, so the tree never holds more than it;
  - a launch asking for other limits resizes the quota and its
    reservation, ENOSPC if the growth does not fit;
  - when the root node is freed (an ephemeral tree removed after its
    launch, or any tree removed), the filesystem's free hook drops the
    entry and the reservation goes back.
- **Two compartments over one tree at once** share its quota.
- **Never less than the tree holds** (fourth Phase 3 audit, J3). A launch
  asking for a lower limit than its tree already holds set the
  reservation to the new limit, below what the tree held, so reserved
  quotas could again add up past the tmpfs. Now the new limits are set
  first (nothing grows past them from then), and the reservation is the
  larger of each new limit and what the tree holds. The launch is let in,
  and its files are refused growth until the tree is back within the
  limit. `compartment.tree_quota_shrink`: a tree holding 16 MiB, then a
  launch asking for 1 MiB: at least 16 MiB stays reserved and a write is
  ENOSPC (with the old resize, 1 MiB was reserved).

### Amended: the default quota is 32 MiB (2026-12-02)

- **Why.** Since H2 a private tree keeps its reservation while no
  program runs over it, so the default quota limits how many
  private-root programs can be installed at all, not only how many run
  at once. At 64 MiB that was three (fourth Phase 3 audit, notes).
- **Decision (owner, 2026-12-02):** the manifest's default `tmpfs_mb`
  is 32 MiB (`keel_manifest::Limits::DEFAULT`, ADR 0040), so seven
  default compartments, or private trees, fit in the 224 MiB. A program
  needing more asks for it with `[limits] tmpfs_mb`. The default node
  quota stays 4,096 (seven fit in 61,440).
- **Unchanged:** reservation stays strict. Quotas are still reserved
  whole at creation, and never below what a tree holds.

## Evidence

- **Host test** (`tmpfs_shares_are_reserved_while_a_compartment_lives`):
  - reservations within the budgets succeed, and one past either is
    refused, taking nothing;
  - an unlimited part reserves nothing;
  - dropping the compartment gives its reservation back.
- **Host test** (`seven_default_quotas_fit_the_launch_ceiling`, in
  `user/manifest`): seven default quotas, bytes and nodes, fit in 224 MiB
  and 61,440 nodes. With the old 64 MiB default it fails.
- **`compartment.tmpfs_shares`** (phase 3): compartments with the
  default 32 MiB quota are made until refused. As many fit as the
  224 MiB allows (less what other compartments hold then), the next is
  ENOSPC, one ending makes room for another, and every reservation comes
  back.
- **Mutation:** with no reservation, every creation succeeds and the test
  fails.
- **`compartment.private_tree_quota`** (phase 3, H2): three compartments,
  one after another, over one tree with an 8 MiB quota each write 8 MiB
  of new files. The first succeeds and the others are ENOSPC; the tree
  holds at most the quota; 8 MiB stays reserved between launches and
  goes back when the tree is removed. With a fresh quota each launch,
  all three succeed and the tree holds 25,153,536 bytes.

### The boot image is outside the caps (ADR 0052)

The boot image's files are no longer counted against `TMPFS_LIMIT` and
`NODE_LIMIT`; the caps grow by exactly what it holds. So the system
tree's 32 MiB share is all for files written after boot, however large
the image (Wine's alone is about 279 MB).

## Not yet covered

- **tmpfs data is not in the memory limit.** A compartment's files are
  bounded by its quota, not its memory limit (ADR 0048).

## Amended: links and taken-on files are paid for (F-0032, 2026-12-15)

A name is paid for by its node's owner. A hard link now needs the
caller's quota to own the node (EXDEV otherwise, as for a link to
another filesystem), so links to a node no quota owns no longer cost
nothing; and a quota that takes on an unowned file by growing it pays
for the file's names then (ENOSPC without room), so unlinking them gives
back only what it paid. The Phase 3 independent review, finding 3;
`docs/SECURITY-FINDINGS.md`, F-0032.
