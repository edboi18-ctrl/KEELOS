# ADR 0049: a FIFO's pipe is per compartment

Status: accepted (Phase 3, F-0016). Amends ADR 0035 (FIFOs) and ADR 0046
(layered roots).

## Context

- **Images are shared.** A read-only image's non-directory nodes are
  shared by every private tree laid over it (ADR 0046): files until
  written (copy-up), links and devices for good. FIFO and socket nodes are
  nodes like any other.
- **A FIFO's pipe went with its node.** Opening a FIFO joins the pipe
  kept for its node (`inode->i_pipe`, ADR 0035), so two compartments over
  one image that held a FIFO shared one pipe: a channel between them.
- **Measured:** compartment B read the 6 bytes compartment A wrote.
  Nothing else lets two compartments communicate (SR-2, ADR 0014,
  `compartment.side_by_side`).
- **Socket nodes** in an image are inert. A bound socket's node is
  pinned, which stops the freeze (EBUSY); a node left by a closed socket
  has no socket behind it (ECONNREFUSED), and a frozen directory takes no
  new name to bind.
- **Who could do it:** only whoever prepared the image could put a FIFO
  there. No compartment can, since an image is read-only. It needs no
  privilege, though: an ordinary directory that is used as an image is
  enough.

Linux shares a FIFO's pipe between any two openers of its inode, including
through an overlayfs lower layer two containers share. Containers avoid
that by not sharing such nodes.

## Decision

A FIFO's pipe is kept by compartment and node, not node alone:
- Processes of one compartment share a FIFO's pipe, as on Linux.
- Two compartments opening the same node get a pipe each, and never
  share one.
- **The system compartment** is no exception: one of its processes
  opening a FIFO in a compartment's tree does not join the compartment's
  pipe. Nothing in Keel uses a FIFO between the two; the launcher's
  channels to a compartment are handles and sockets.

The node's pipe is still made by the compartment's first opener and
charged to it (ADR 0048).

## Evidence

- **`compartment.fifo_per_compartment`** (phase 3, and the escape
  scenario):
  - an image holds a FIFO and is laid over two private trees;
  - in compartment A, `user/tests/fifopeer hold` holds the FIFO open and
    writes "secret";
  - in compartment B, `fifopeer peek` opens the same node and reads end of
    file, then writes and reads back its own bytes.
- **Mutation:** with the pipe kept by node alone (the code before), B
  reads A's 6 bytes and the test fails.

## Not yet covered

- **Images with FIFOs or sockets** are frozen and laid as any other.
  Refusing them would be stricter. Keeping the pipe per compartment makes
  them harmless instead, and an application's own image may want a FIFO.
