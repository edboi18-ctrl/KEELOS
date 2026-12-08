# ADR 0058: the Phase 2 program under Wine; peldr only in phase 2 boots

Status: accepted (owner, 2026-12-07: "Go ahead with P4-T8", and on how
far to retire `peldr`, "Phase 2 boots only"; Phase 4, P4-T8). Builds on
ADR 0057 (`hello-crt.exe` under Wine) and the Phase 2 loader (`user/peldr`).

## Context

- **P4-T8:** "Run the Phase 2 `hello-console.exe` under Wine; retire
  `peldr` from the default image."
- **`peldr` was never in the default image.** A normal or release boot
  carries only `keel-init`, `keel-shell` and `keel-launch`
  (`build::SYSTEM_PROGRAMS`). `peldr` and the program it runs,
  `/winetest/hello.exe`, were in every test, fuzz and stress image, with
  the other test programs.
- **Phase 2's acceptance** is still `peldr` running `hello.exe` on Keel
  (spec section 9), and the PE parser's host fuzz target (P2-S1) uses the
  same file. Both should keep passing.

## Decision

- **`peldr` and `/winetest/hello.exe` are only in the phase 2 test
  image** (`build::peldr_in_image`), the owner's choice among: phase 2
  only, removing `peldr` entirely, or leaving the images as they were.
  The phase 1, 3 and 4 images, fuzz and stress boots, and release images
  do not carry them. `peldr` is still built, for the phase 2 image and
  its runs under Linux.
- **Wine runs the same `hello.exe` from phase 4 on:** a copy in Wine's
  base image at `/apps/wine/test/hello.exe`, run by
  `/apps/wine-console.toml` (`wine /test/hello.exe`, made by
  `wine::manifest`).
- **Boot tests (phase 4):**
  - `wine.console`: through keel-launch with `wine_run` (ADR 0057):
    every Wine process ends, keel-launch returns 0, the ephemeral root
    is removed;
  - `peldr.retired`: neither `/test/peldr` nor `/winetest/hello.exe` is
    in the image.
- **xtask requires its line on phase 4 serial,**
  `Hello from a Windows executable on Keel`, as a terminal shows it
  (ADR 0057). Without `peldr` in that image, only Wine can print it.

## Evidence

- **Linux first:** in the pinned Alpine image with the pinned Wine tree,
  prefix template and Keel's environment for Wine, `wine /hello.exe`
  wrote exactly `Hello from a Windows executable on Keel\r\n` (`od -c`)
  and exited 0.
- **Keel:** `cargo xtask test --phase 4`: `wine.console` and
  `peldr.retired` pass and xtask finds the line; `cargo xtask test
  --phase 2`: `acceptance.peldr_hello`, `peldr.relocated` and
  `peldr.refuses_non_pe` still pass.
- Host test `build::tests::peldr_only_in_phase_2`: phase 2 test boots
  carry it; normal, phases 1, 3 and 4, fuzz, stress, traced and release
  boots do not.
- Mutations, in one phase 4 boot:
  - `peldr_in_image` always true: `peldr.retired` fails (both files
    present), and so does the host test;
  - the manifest naming `/test/missing.exe`: `wine.console` fails
    (Wine exits with status 53).

## Not yet covered

- **P4-T9**, exception handling (SEH `__try/__except` and C++
  `try/catch` on an access violation), is next.
