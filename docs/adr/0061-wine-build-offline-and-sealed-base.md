# ADR 0061: Wine built offline; Wine's image sealed on Keel

Status: accepted (owner, 2026-12-11: "Go ahead with P4-S1", and on how
read-only Wine's image must be, "No copy-up of base"; Phase 4, P4-S1).
Amends ADR 0046 (layered roots) and the Wine build (ADR 0053,
`wine/build/`).

## Context

- **P4-S1:** "Wine source archive pinned and verified; built in a
  container step with no network access once sources are fetched; the
  output image is read-only on Keel." (SR-29.)
- **Spec section 3:** "the Wine binaries and the template prefix are a
  read-only image. A compartment cannot modify Wine itself."
- **Where things stood:**
  - the source archive was pinned by SHA-256 (its upstream signature
    checked when pinned) and every Alpine package by SHA-256, installed
    with `apk --no-network`;
  - but `configure`, `make`, the strip and the trace ran with Docker's
    default network;
  - on Keel the shared image was frozen (EROFS, ADR 0046), but a
    compartment could change its own copy of a Wine file (copy-up), or
    remove a Wine file from its private tree and put its own in its
    place. With an `ephemeral` root that copy went with the compartment;
    with a `private` root it would have stayed for that application's
    later launches.

## Decision

### The build: everything fetched first, then no network

- **`sources` stage:** fetches the pinned packages and the Wine source
  and checks every SHA-256. It is the only stage with a network.
- **`build` and `trace`:** every step is `RUN --network=none` (Dockerfile
  reference: RUN --network, minimum Dockerfile version 1.3; the
  frontend BuildKit bundles, so no unpinned `# syntax=` image is pulled).
  The packages and the source are checked against their SHA-256 again
  after the copy, apk installs with `--no-network`, and `configure`,
  `make`, the strip and the trace run offline.
- **`require-offline`** (`wine/build/require-offline`) starts every
  offline step and fails the build unless the loopback is the step's
  only network interface, so a step that lost its `--network=none`
  cannot pass unnoticed. In the trace step, whose commands are joined
  with `;`, it ends the step with `exit 1`.

### On Keel: a sealed base

- **`layer(factory, into, from, flags)`:** the native call has a fourth
  argument; `LAYER_SEAL` (1) seals what it lays; other bits are EINVAL.
- **keel-launch seals the manifest's `base`,** for every manifest, not
  only Wine's; the `prefix` (the template) is laid unsealed, as before.
- **What sealing means** (`Fs`, the node's `sealed` flag):
  - a file, link or device the sealed layer laid (an image node) is
    never copied up, so whatever would copy it up (opening it for
    writing, truncating, chmod and utimensat by path) is EROFS;
  - it cannot be unlinked or renamed, and nothing can be renamed over it
    (EROFS), so it cannot be replaced either;
  - a directory the sealed layer laid (the private tree's own) cannot be
    removed, renamed, renamed over, chmodded or have its times set
    (EROFS); names can still be added to it and removed again, so
    `/tmp` keeps working, and its new entries are the compartment's own;
  - layering itself is exempt, so a later layer (the prefix) can still
    replace a name the base laid.
- **Discarding:** keel-launch removes an ephemeral root (after its
  compartment, or one left over) with `layer(factory, root, -1,
  LAYER_DISCARD)` (flag 2), which empties `root` whatever a sealed layer
  laid there; then `rmdir`. It needs CREATE on the factory and on
  `root`, as laying does, so only the factory's holder can; `root` must
  not be part of an image (EROFS). DISCARD with SEAL, or an unknown bit,
  is EINVAL; the flags are checked after the handles, so a bad handle is
  EBADF whatever the flags. A flag rather than a native call of its own
  (owner's choice), so the interface stays under ten calls (spec section
  3, ADR 0040).
- **An image once laid sealed stays sealed** (the flag is on its
  nodes): laid later as a prefix, its files could not be copied up.
  keel-launch never does that.

## Evidence

- Host test `vfs::tests::a_sealed_layer_cannot_be_changed_or_removed`;
  each of its nine rules mutation-checked (no copy-up; no unlink; no
  rename of it; none over it; no chmod; no utimensat; directories
  sealed; image nodes sealed; layering exempt): every mutant fails it.
- Boot test `wine.sealed` (phase 4): launchprobe's `winesealed` mode in
  Wine's compartment, under Wine's root, environment and allowlist:
  writing, truncating, chmodding, unlinking and renaming Wine's files,
  renaming `/opt/wine`, chmodding `/opt/wine/bin`, and renaming a file
  of its own over `wine` are EROFS; its own file in `/tmp` can be
  removed and the prefix written; the image's `wine` is unchanged.
- The P3-S5 test (`phase3_layered_roots`, launchprobe's `layered` mode)
  now expects EROFS where it used to copy up a base file, and that the
  base is still the base's on the second launch of the private tree.
- Every Wine test still passes with the base sealed.
- The Wine build: a local build of the stages up to unpacking the source
  (fetch, then the offline install and unpack) passes; with
  `--network=none` removed from one step, `require-offline` fails it
  ("network interfaces besides lo: eth0"). The full build (configure,
  make, strip and the trace, offline) runs in the wine-image workflow,
  which a change under `wine/` starts; this container cannot run its
  hours-long compile.
- Boot-level mutation: keel-launch laying the base unsealed fails
  `wine.sealed`. Discarding: when the discard did not reach the kernel
  (a first version, a native call the dispatcher did not route),
  `launch.layered` failed ("ephemeral gone false"), so its check covers
  it.

## Not yet covered

- **Writes through a descriptor opened before** are EROFS already for
  any image node (ADR 0046); unchanged.
- **The trace step runs Wine offline,** which matches Keel (no network
  before Phase 7).
