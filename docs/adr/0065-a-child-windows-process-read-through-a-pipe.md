# ADR 0065: a child Windows process read through a pipe

Status: accepted (Phase 4 acceptance).

## Context

Acceptance P4 ends with "a test that spawns a child Windows process and
reads its output through a pipe", with output identical to the Linux
reference. Every Wine program run so far was a single Windows process
(the twins of ADR 0064 start a child, but read nothing from it).

## Decision

- **`fixtures/pipes/pipes.exe`:** C, built with the MinGW-w64 packages
  the Wine build pins (`fixtures/hello-crt`'s recipe), reproducible, its
  hash checked by xtask, at `/test/pipes.exe` in Wine's base image. It
  follows Microsoft's "Creating a Child Process with Redirected Input and
  Output":
  - two anonymous pipes (`CreatePipe`, inheritable), with the parent's
    ends made not inheritable (`SetHandleInformation`);
  - itself as the child (`CreateProcessA`, `STARTF_USESTDHANDLES`,
    handles inherited), standard output and error on one pipe, input on
    the other;
  - the parent closes its copies of the child's ends, so the output
    pipe breaks when the child ends;
  - it writes `ping` to the child's input, reads the child's output to
    `ERROR_BROKEN_PIPE` (ReadFile's answer once an anonymous pipe's
    writer is gone), and checks the child's exit code.
- **What goes through the pipe:** three lines, the child's input echoed,
  and a 100,000-byte block, more than a pipe holds, so the child must
  block until the parent reads. The parent prints every line it read,
  checks every byte of the block, and checks the exit code is 7.
- **Linux first:** under the pinned Wine in the same Alpine image with
  Keel's environment for Wine and no network, it prints nine lines and
  exits 0. xtask requires the same nine lines on phase 4's serial.
- **Boot test `wine.pipes`:** runs it through keel-launch
  (`/apps/wine-pipes.toml`, the `wine-console` profile) with `wine_run`:
  exit 0, every Wine process ended, the ephemeral root removed.
- **In P4-S3's observed window:** it runs while the kernel records what
  Wine asks for, so a call outside `wine-console` would fail
  `wine.observed` (ADR 0063). None did: the observation is the same 85
  calls, and the profile is unchanged.

## Evidence

- `cargo xtask test --phase 4`: `wine.pipes` passes and the nine lines
  are on serial, as on Linux; `wine.observed` finds nothing outside
  `wine-console`. No kernel change was needed.
- Mutations, each through phase 4:
  - a `pipes.exe` whose child exits 8: the parent prints `pipes: child
    exit code 8` and `pipes: the child's exit code FAILED`, exits 22, and
    `wine.pipes` fails (xtask also misses `pipes: child exit code 7`);
  - a kernel whose pipes and stream sockets claim a write of more than
    64 KiB without delivering it: `wine.pipes` fails (the run does not
    end within its four minutes: the parent waits for bytes that never
    come).
- Phase 4 now takes 376 s under TCG (its main boot's limit is 600 s).

## Consequences

- Acceptance P4's functional items are all met: `wine cmd /c echo
  hello`, `hello-crt.exe`, `hello-console.exe`, the SEH and C++
  exception test, and this one, each with its output as on Linux.
- What remains of Phase 4 is P4-S6, reproducible images (SR-30).
