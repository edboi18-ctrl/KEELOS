# ADR 0051: keyboard input and the clipboard between compartments

Status: proposed (2026-11-30), for the phase that adds a display. Nothing
here is built yet. It answers the owner's idea of encrypting keyboard
input and the clipboard, and records why the design below routes them
instead.

## Context

- **Today.**
  - There is no clipboard and no display server.
  - The kernel decodes the PS/2 keyboard itself (`keel_core::keyboard`,
    `hal::drivers::ps2`) and feeds the one text console.
  - A program started with `keel-launch` gets its launcher's terminal as
    its input (`launch` in `user/keel-launch/src/main.rs`).
  - `TIOCSTI`, the call that types into a terminal, is ENOTTY
    (`kernel/linux-abi/src/tty.rs`), so no program can fake keyboard
    input.
- **What changes.**
  - Wine's first GUI program (Notepad, `docs/STATUS.md`) needs a display,
    a pointer, keyboard focus and a clipboard.
  - Wine keeps its own clipboard among its processes. Copying between two
    compartments needs something outside both.
- **The owner's idea:**
  - feed keyboard input through a streaming encryption pipeline, which a
    compartment decrypts;
  - encrypt anything copied to the clipboard the same way;
  - have the compartment the user clicks into pull the data and decrypt
    it before pasting.
- **What goes wrong elsewhere.**
  - **X11:** any client can read every other client's keystrokes, by
    design. "One application can sniff or inject keystrokes to another
    one", shown with `xinput test` as an ordinary user (Rutkowska, 2011).
  - **Wayland:**
    - keys go only to the surface with keyboard focus (`wl_keyboard.key`:
      the compositor "must not send this event if the wl_keyboard did not
      have an active surface");
    - the clipboard selection is sent to a client "immediately before
      receiving keyboard focus" (`wl_data_device.selection`).
  - **Qubes OS:**
    - gives each VM "its own local, isolated, dummy X server";
    - moves clipboard data between VMs only when the user presses a key
      combination.

## Decision (proposed)

### Why not encryption

Encryption hides data from someone who can see it on its way but does not
hold the key. Inside one Keel kernel there is no such party:
- **The kernel** decodes every key, and would hold every key, so nothing
  is hidden from it.
- **The receiving compartment** decrypts, so it sees the plaintext
  anyway.
- **Other compartments** see only what the kernel routes to them. That is
  the compartment model the escape suite tests (ADR 0047).

So encrypting the route hides the data from no one who could otherwise
read it. It would also cost:
- **The programs cannot use it.** Wine and Linux programs expect plain
  key events and clipboard text. Decryption would sit at the
  compartment's edge, which is exactly where the kernel already hands
  over plaintext.
- **New kernel code to audit.** It needs an authenticated cipher, keys
  per compartment and nonce bookkeeping. `keel_core::crypto` today has
  only ChaCha20's block function and BLAKE2s, for the random-number
  generator.

Encryption earns its place where data leaves the kernel's control, such
as clipboard history written to disk, or data sent over a network.

What protects keystrokes and the clipboard is where the kernel sends
them, and that the user, not a program, decides when data moves.

### Keyboard input

- **Focus belongs to the kernel.** Key events go only to the compartment
  with keyboard focus, whatever display design is chosen. No compartment
  can read another's keys.
- **No faked input across compartments.** As with `TIOCSTI` now, a
  compartment can give input only to itself.
- **Reserved keys.**
  - A few key combinations are taken by the kernel from the keyboard
    driver before any compartment sees them: the clipboard's (below), and
    one to switch focus.
  - Programs can neither receive nor fake them.

### The clipboard between compartments

Qubes' design, adapted:
- **Within a compartment:** unchanged. Wine's own clipboard.
- **The kernel holds one clipboard** for moving data between
  compartments.
  - No compartment can read it by asking.
  - It is pushed into a compartment by the user's paste key, never pulled
    by a program. A pull would let any program read the clipboard
    whenever it liked.
- **Copy:** the user presses the copy combination (Qubes uses
  Ctrl+Shift+C) with the source focused. The kernel takes that
  compartment's current selection.
- **Paste:**
  - The user presses the paste combination (Ctrl+Shift+V) in the target.
  - The kernel puts the text into the target's own clipboard, then clears
    its copy, so one copy is pasted once. Qubes: it "clears the global
    clipboard, ensuring that only qube B will have access to the copied
    text".
  - The user then pastes as usual, with Ctrl+V.
- **Policy, per manifest:**
  - whether the compartment may send, and whether it may receive;
  - a size cap;
  - text only at first, with control characters and terminal escape
    sequences removed.
- **Shown and logged:**
  - The user sees the source and target compartments' names on each
    paste.
  - Each move is an audit-log record (ADR 0045).
- **Charged:** while the kernel holds a copy, it is charged to the source
  compartment's kernel memory (ADR 0048).

### Threats to design for (from Qubes' documentation)

- **Less trusted into more trusted.**
  - Qubes: "performing a copy and paste operation from a *less trusted*
    to a *more trusted* qube is always potentially insecure, since the
    data that you copy could exploit some hypothetical bug in the target
    qube."
  - The policy should let the owner forbid that direction.
- **Focus stealing.**
  - Qubes: "a malicious qube could potentially 'steal the focus' by
    creating a window just before you press `Ctrl` + `Shift` + `V`".
  - The focused compartment's name must be shown where no compartment
    can draw.
  - A focus change just before a paste key should cancel the paste.

### What this needs first: the display design

How Wine draws and gets its input decides whether any of this holds:
- **One shared X server** (`winex11.drv`) would let every client read
  every other's keystrokes, as above, whatever the kernel does.
- **Two designs keep the isolation:**
  - each compartment gets its own display server, as on Qubes, and a
    Keel-owned compositor shows them;
  - or Keel's compositor itself routes input and the clipboard by focus,
    as Wayland does.

That choice belongs to the display's own ADR; this one records what the
display must guarantee.

## Consequences

- Copying between compartments takes two extra key presses, as on Qubes.
- The kernel gains one object (the clipboard), a few reserved key
  combinations, and a manifest field.
- No new cryptography in the kernel.

## Open questions for the owner

- Which key combinations to reserve, so that none collides with what
  programs in compartments use.
- Whether a compartment's clipboard is wiped some time after a paste.
  Qubes offers an optional service that wipes it a minute after the last
  paste.
- Whether to allow formats other than text, such as images or files, and
  how to check them.

## Sources (read 2026-11-30)

- Qubes OS documentation, "How to copy and paste text",
  https://doc.qubes-os.org/en/latest/user/how-to-guides/how-to-copy-and-paste-text.html
  (redirected from https://www.qubes-os.org/doc/how-to-copy-and-paste-text/).
- Joanna Rutkowska, "The Linux Security Circus: On GUI isolation",
  23 April 2011,
  https://theinvisiblethings.blogspot.com/2011/04/linux-security-circus-on-gui-isolation.html.
- Wayland core protocol, `wl_data_device.selection` and `wl_keyboard`
  (`enter`, `key`), read through https://wayland.app/protocols/wayland.
  freedesktop.org's GitLab refused the automated fetch.
