# ADR 0062: no Wine in the init compartment

Status: accepted (owner, 2026-12-11: "Ok, carry on with P4-S2"; Phase 4,
P4-S2). Builds on ADR 0046 and ADR 0061 (images, the sealed base) and
ADR 0054 (Wine's compartment root under `/apps`).

## Context

- **P4-S2:** "Every Wine run on Keel goes through `keel-launch` with a
  manifest. There is no way to start Wine in the init compartment."
  (C5, SR-5.)
- **C5:** "No Wine binary runs on Keel outside a compartment, even in
  development builds." **SR-5:** "The kernel is the only boundary. No
  policy depends on cooperation from code inside a compartment."
- **Where things stood:** Wine's compartment root is `/apps/wine` (and
  its prefix template `/apps/wine-prefix`) in the system tree. Every Wine
  run so far went through keel-launch, but nothing stopped a program in
  the init compartment (keel-shell, say) from running
  `/apps/wine/opt/wine/bin/wine` directly, mapping its libraries, or
  copying its files to `/tmp` and running them there. The images were
  frozen only when first laid, so until then they could even be changed.

## Decision

- **Application images are launch-only from boot.** Right after the
  initramfs is unpacked, before any user program runs, the kernel takes
  each directory directly beneath `/apps` as an application image
  (`linux-abi` `fs::init`, `APPS`): it freezes it and marks each of its
  files, links and devices launch-only (`Fs::mark_launch_only`). The
  files directly in `/apps` (the manifests) are not touched. The boot
  log says how many images it marked.
- **A launch-only node is usable only from a compartment's own tree:**
  a process whose root is the system root (the init compartment, or any
  compartment whose root is `/`) gets EACCES (`Fs::check_launch_only`)
  when it:
  - opens it, in any mode (so it cannot read, copy or map it either);
  - opens it through `/proc` (an `exe` link);
  - executes it, as a program or as a `#!` interpreter;
  - loads it as a program's dynamic linker (`PT_INTERP`);
  - spawns it into such a compartment (native `spawn`);
  - hard-links it (linkat): a frozen image's node could otherwise get a
    name in a directory that is not frozen. (A first run found this: the
    link succeeded. The new name still named the launch-only node, so
    opening or running it was still refused, but it is refused now too.)
- **Directories stay usable:** a process may still list, stat and open
  an image's directories, as keel-launch does to lay them.
- **In a compartment keel-launch made for it,** the root is the private
  tree the image was laid in, so the same nodes open and run normally.

Why the file node rather than the path: the image's files are the same
nodes in the system tree and in every private tree laid from it, so the
check is on the caller's root. A compartment whose root is not `/`
reaches an image's files only if its tree was laid from that image,
which only keel-launch, holding the factory, does.

## Evidence

- Host test `vfs::tests::a_launch_only_image_is_refused_from_the_system_root`:
  marking freezes the image and marks its three non-directory nodes; from
  the system root they are EACCES, the directories and other files not;
  laid in a private tree, the same nodes are usable from that root.
- Boot test `wine.not_in_init` (phase 4): launchprobe's `initapps` mode,
  an ordinary program in the init compartment, finds Wine and
  launchprobe's own copy in Wine's image not executable, Wine's binary,
  musl's loader, `ntdll.so` and the prefix's `system.reg` not openable
  (EACCES), a hard link of Wine into `/tmp` refused (EACCES), and `/apps/wine`
  still openable as a directory and Wine's binary still stat-able.
- Every Wine test still passes: they all run through keel-launch.
- Mutations, each failing `wine.not_in_init` (one phase 4 boot each):
  - no marking at boot, and no check in execve: Wine ran in the init
    compartment (the probe was replaced by Wine, which exited 1);
  - no check in openat: Wine's binary opened (status 101);
  - no check in linkat: the link made (status 102);
  - and `check_launch_only` always allowing: the host test fails.
- The interpreter, `/proc` and native-spawn checks have no test of their
  own: no program in the image names a launch-only dynamic linker, init
  sees no Wine process in `/proc`, and nothing spawns a launch-only
  program into a compartment rooted at `/`. They are the same call.

## Not yet covered

- **A descriptor passed out of a compartment** (SCM_RIGHTS over a Unix
  socket) to a process in the init compartment would let that process
  read or map the file. No Wine compartment has a socket to the init
  compartment today.
- **Bytes from elsewhere:** the rule covers the image; a user in the init
  compartment who writes a Wine binary from another source is outside
  what the kernel can tell apart. There is no other source in the image.
