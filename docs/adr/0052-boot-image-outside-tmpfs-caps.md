# ADR 0052: the boot image is outside the tmpfs caps

Status: accepted (owner, 2026-12-02; Phase 4). Extends ADR 0050 (tmpfs
quotas reserved) and ADR 0046 (images).

## Context

- **Keel's root filesystem is in RAM** (spec decision D5): the initramfs
  is unpacked into the one tmpfs at boot.
- **Its caps were for everything.** The tmpfs is capped at 256 MiB of
  file data (`TMPFS_LIMIT`) and 65,536 nodes (`NODE_LIMIT`). The boot
  image's files counted against both, alongside every file written
  after boot. Compartments may reserve the caps less the system tree's
  share (ADR 0050), so the image also ate into that share: an image
  over 32 MiB would have broken ADR 0050's guarantee.
- **Wine does not fit.** Wine 11.0's trimmed install is about 279 MB (909 MB
  before trimming; `wine/build/README.md`), over the whole 256 MiB.
- **The spec budgets the image separately:** an uncompressed root image
  of at most 1.5 GB, Wine and its prefix template included (section 5,
  "Memory budget").

## Decision

- **The image is not counted.** `Fs::unpack_image` unpacks the boot
  image with the caps lifted, then sets each cap to its old value plus
  exactly what the image added (`keel_core::vfs`). What is left for
  files written after boot is still 256 MiB and 65,536 nodes, less the
  root directory and `/dev`, `/tmp` and the other nodes boot adds.
- **What bounds the image instead:** the boot module it comes from,
  whose hash Limine checks (SR-27), the spec's 1.5 GB budget, and the
  allocation check every file buffer passes (C3), as before.
- **ADR 0050 is unchanged:** compartments reserve from `TMPFS_LIMIT`
  less the system tree's 32 MiB, and that 32 MiB is now all the system
  tree's own.
- **A removed image file** gives its bytes to the tree like any other
  file. The caps stay grown, so the room after boot can only grow by
  what the image held. Most of the image is frozen (ADR 0046) and cannot
  be removed.

## Evidence

- **Host test** (`the_image_is_outside_the_caps`): a 16-byte image in a
  tree capped at 10 bytes and 3 nodes unpacks; the tree still takes
  exactly 10 more bytes and 2 more nodes; the same image through a plain
  `unpack` does not fit. **Mutation:** with the caps restored unchanged
  after the unpack, the test fails.
- **`fs.image_outside_limit`** (boot): the byte cap is `TMPFS_LIMIT`
  plus exactly the image's file bytes, and the node cap is over
  `NODE_LIMIT`. **Mutation:** with `unpack` at boot instead, it fails.

## Not yet covered

- **The image is held twice.** The boot module stays in memory and
  each file is copied out of it. For Wine that is about 279 MB more
  than needed. Serving frozen files from the module's pages is a later
  change.
