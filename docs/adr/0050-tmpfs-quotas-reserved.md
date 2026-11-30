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

With the default quota (64 MiB), three compartments fit at once. A
manifest asking for less fits more. Raising `TMPFS_LIMIT` makes room for
more, at the cost of memory headroom on the 8 GB target: tmpfs data is
RAM, outside every compartment's memory limit (ADR 0048, "Not yet
covered"). The owner chose strict reservation over that trade
(2026-11-30).

## Evidence

- **Host test** (`tmpfs_shares_are_reserved_while_a_compartment_lives`):
  - reservations within the budgets succeed, and one past either is
    refused, taking nothing;
  - an unlimited part reserves nothing;
  - dropping the compartment gives its reservation back.
- **`compartment.tmpfs_shares`** (phase 3): compartments with 64 MiB
  quotas are made until refused. As many fit as the 224 MiB allows (less
  what other compartments hold then: 3 in the boot), the next is
  ENOSPC, one ending makes room for another, and every reservation comes
  back.
- **Mutation:** with no reservation, every creation succeeds and the test
  fails.

## Not yet covered

- **tmpfs data is not in the memory limit.** A compartment's files are
  bounded by its quota, not its memory limit (ADR 0048).
