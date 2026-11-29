//! Pipes and eventfd counters as data (P3-T10, ADR 0025), tested on the
//! host; `keel-linux-abi` adds blocking, signals and descriptors. Rules
//! from Linux v6.12 `fs/pipe.c` and `fs/eventfd.c`.

use alloc::collections::VecDeque;

use crate::compartment::Held;
use crate::epoll::{EPOLLIN, EPOLLOUT, EPOLLRDNORM, EPOLLWRNORM, Wakes};
use crate::poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM};

/// Writes of at most this many bytes are atomic (`PIPE_BUF`,
/// `include/uapi/linux/limits.h`): they go in whole or wait.
pub const PIPE_BUF: usize = 4096;
/// A pipe holds this many bytes: 16 buffers of a page (`PIPE_DEF_BUFFERS`,
/// `include/linux/pipe_fs_i.h`). Linux counts buffers, not bytes, so a pipe
/// filled by many small unmerged writes can be full with fewer bytes; Keel
/// counts bytes (ADR 0025).
pub const PIPE_CAPACITY: usize = 16 * 4096;

/// What a read or write did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Io {
    /// Moved this many bytes (0 on a read: end of file).
    Done(usize),
    /// Nothing could move now; a blocking caller waits.
    WouldBlock,
    /// A write with no reader left: EPIPE, and SIGPIPE to the writer.
    Broken,
    /// A write the owner's memory budget has no room for (ADR 0048):
    /// ENOMEM, nothing written.
    NoMemory,
}

/// One pipe: the bytes in it and how many open ends of each kind it has.
#[derive(Debug)]
pub struct Pipe {
    data: VecDeque<u8>,
    /// The buffer's memory, its whole capacity, charged to the
    /// compartment that made the pipe (ADR 0048).
    held: Held,
    pub readers: u32,
    pub writers: u32,
    /// How many times a FIFO has been opened for reading and for writing
    /// (`r_counter`, `w_counter`): a FIFO's open waits for the other count
    /// to change (`wait_for_partner`, ADR 0035).
    pub r_counter: u32,
    pub w_counter: u32,
    /// The wakes of the readers' queue (`rd_wait`) and the writers'
    /// (`wr_wait`), for epoll (ADR 0026).
    pub rd_wakes: Wakes,
    pub wr_wakes: Wakes,
}

impl Default for Pipe {
    fn default() -> Self {
        Self::new()
    }
}

impl Pipe {
    /// A pipe with one read end and one write end (pipe2).
    pub fn new() -> Self {
        Pipe {
            data: VecDeque::new(),
            held: Held::none(),
            readers: 1,
            writers: 1,
            r_counter: 0,
            w_counter: 0,
            rd_wakes: Wakes::default(),
            wr_wakes: Wakes::default(),
        }
    }

    /// A FIFO's pipe as its first open makes it (`alloc_pipe_info`): no
    /// reader and no writer yet; each open adds its own.
    pub fn fifo() -> Self {
        Pipe {
            readers: 0,
            writers: 0,
            ..Pipe::new()
        }
    }

    /// Bytes waiting (FIONREAD).
    /// The same pipe, its buffer charged to `held`'s memory as it grows
    /// (`held` holds the pipe object's own size to start with).
    pub fn charged(self, held: Held) -> Self {
        Pipe { held, ..self }
    }

    /// Bytes of memory the pipe's buffer holds now.
    pub fn buffer_bytes(&self) -> usize {
        self.data.capacity()
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Makes room for `n` more bytes, charged (ADR 0048): the buffer
    /// doubles, up to `PIPE_CAPACITY`, so small writes do not each copy it.
    /// False, changing nothing, if the charge does not fit.
    fn reserve(&mut self, n: usize) -> bool {
        let len = self.data.len();
        let have = self.data.capacity();
        if len + n <= have {
            return true;
        }
        let target = (have * 2).clamp(64, PIPE_CAPACITY).max(len + n);
        let base = self.held.bytes().saturating_sub(have);
        if !self.held.resize(base + target) {
            return false;
        }
        self.data.reserve_exact(target - len);
        // The allocator may round up; charge what it gave.
        let got = self.data.capacity();
        if !self.held.resize(base + got) {
            self.data.shrink_to(have.max(len));
            let _ = self.held.resize(base + self.data.capacity());
            return false;
        }
        true
    }

    /// Frees the buffer once it is empty, and its charge with it.
    fn release_if_empty(&mut self) {
        if self.data.is_empty() && self.data.capacity() > 0 {
            let base = self.held.bytes().saturating_sub(self.data.capacity());
            self.data = VecDeque::new();
            let _ = self.held.resize(base);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// `pipe_read`: what is there, up to `buf.len()`; empty with no writer
    /// left is end of file (0); empty otherwise would block.
    pub fn read(&mut self, buf: &mut [u8]) -> Io {
        if self.data.is_empty() {
            return if self.writers == 0 {
                Io::Done(0)
            } else {
                Io::WouldBlock
            };
        }
        let was_full = self.data.len() == PIPE_CAPACITY;
        let n = buf.len().min(self.data.len());
        for (slot, byte) in buf.iter_mut().zip(self.data.drain(..n)) {
            *slot = byte;
        }
        self.release_if_empty();
        // `pipe_read` wakes the writers only if the pipe was full.
        if was_full {
            self.wr_wakes.wake(EPOLLOUT | EPOLLWRNORM);
        }
        Io::Done(n)
    }

    /// `pipe_release` for one end: when the last reader or the last
    /// writer goes but not both, both queues are woken for everything.
    pub fn close_end(&mut self, writer: bool) {
        if writer {
            self.writers -= 1;
        } else {
            self.readers -= 1;
        }
        if (self.readers == 0) != (self.writers == 0) {
            self.rd_wakes.wake(0);
            self.wr_wakes.wake(0);
        }
    }

    /// Puts bytes back at the front, as if never read (a read whose copy
    /// out faulted: `pipe_read` leaves them in the pipe).
    pub fn unread(&mut self, bytes: &[u8]) {
        // The bytes were in the buffer a moment ago, so they fit what the
        // compartment had; if the charge cannot be made again they are
        // kept anyway rather than lost.
        let _ = self.reserve(bytes.len());
        for &b in bytes.iter().rev() {
            self.data.push_front(b);
        }
    }

    /// `pipe_write`: nothing to write is 0 even with no reader; no reader
    /// is broken; an `atomic` write (the whole write(2) is at most
    /// PIPE_BUF, which the caller decides, as the rest of a longer write is
    /// never atomic) goes in whole or would block; any other takes what
    /// room there is (would block if none).
    pub fn write(&mut self, data: &[u8], atomic: bool) -> Io {
        if data.is_empty() {
            return Io::Done(0);
        }
        if self.readers == 0 {
            return Io::Broken;
        }
        let room = PIPE_CAPACITY - self.data.len();
        let n = if atomic {
            if room < data.len() {
                return Io::WouldBlock;
            }
            data.len()
        } else if room == 0 {
            return Io::WouldBlock;
        } else {
            room.min(data.len())
        };
        if !self.reserve(n) {
            return Io::NoMemory;
        }
        self.data.extend(&data[..n]);
        // `pipe_write` wakes the readers after every write once the pipe
        // has been polled ("Epoll nonsensically wants a wakeup whether the
        // pipe was already empty or not").
        self.rd_wakes.wake(EPOLLIN | EPOLLRDNORM);
        Io::Done(n)
    }

    /// `pipe_poll` for an end: the read end is readable with data and hung
    /// up with no writer; the write end is writable with room and in error
    /// with no reader.
    pub fn poll(&self, reader: bool) -> u16 {
        let mut mask = 0;
        if reader {
            if !self.data.is_empty() {
                mask |= POLLIN | POLLRDNORM;
            }
            if self.writers == 0 {
                mask |= POLLHUP;
            }
        } else {
            if self.data.len() < PIPE_CAPACITY {
                mask |= POLLOUT | POLLWRNORM;
            }
            if self.readers == 0 {
                mask |= POLLERR;
            }
        }
        mask
    }
}

/// An eventfd's counter (`fs/eventfd.c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventCounter {
    pub count: u64,
    /// EFD_SEMAPHORE: a read takes 1, not everything.
    pub semaphore: bool,
    /// The wakes of its queue (`wqh`), for epoll: EPOLLOUT after a read,
    /// EPOLLIN after a write (ADR 0026).
    pub wakes: Wakes,
}

impl EventCounter {
    /// `eventfd_read`: the counter (or 1 with EFD_SEMAPHORE), which is
    /// taken off it; None while it is 0 (would block).
    pub fn read(&mut self) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        let n = if self.semaphore { 1 } else { self.count };
        self.count -= n;
        self.wakes.wake(EPOLLOUT);
        Some(n)
    }

    /// `eventfd_write`: adds `n`, which must not be u64::MAX (EINVAL, the
    /// caller's check); false (would block) unless the sum stays below
    /// u64::MAX.
    pub fn write(&mut self, n: u64) -> bool {
        if u64::MAX - self.count > n {
            self.count += n;
            self.wakes.wake(EPOLLIN);
            true
        } else {
            false
        }
    }

    /// `eventfd_poll`: readable above 0; writable below u64::MAX - 1; in
    /// error at u64::MAX (which only the kernel's own signalling reaches).
    pub fn poll(&self) -> u16 {
        let mut mask = 0;
        if self.count > 0 {
            mask |= POLLIN;
        }
        if self.count == u64::MAX {
            mask |= POLLERR;
        }
        if u64::MAX - 1 > self.count {
            mask |= POLLOUT;
        }
        mask
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pipes_buffer_is_charged_and_given_back() {
        use crate::compartment::{Budget, KernelMemory};
        use alloc::sync::Arc;
        // 4 frames: 16 KiB, a quarter of a full pipe.
        let frames = Arc::new(Budget::new(4));
        let k = Arc::new(KernelMemory::new(frames.clone()));
        let mut p = Pipe::new().charged(k.hold(0).unwrap());
        assert_eq!(p.write(&[1; 4000], false), Io::Done(4000));
        assert!(k.bytes() >= 4000 && k.bytes() == p.buffer_bytes());
        // Small writes do not reallocate each time: the buffer doubles.
        for _ in 0..100 {
            assert_eq!(p.write(&[2; 10], false), Io::Done(10));
        }
        assert!(p.buffer_bytes() >= 5000 && p.buffer_bytes() <= 16384);
        // Past the budget: refused, nothing written, the charge unchanged.
        let before = (p.len(), k.bytes());
        assert_eq!(p.write(&[3; 20000], false), Io::NoMemory);
        assert_eq!((p.len(), k.bytes()), before);
        assert!(frames.used() <= 4);
        // Reading part keeps the buffer; reading all frees it.
        let mut buf = [0u8; 5000];
        assert_eq!(p.read(&mut buf[..100]), Io::Done(100));
        assert_eq!(k.bytes(), before.1);
        while p.read(&mut buf) != Io::WouldBlock {}
        assert_eq!((k.bytes(), frames.used()), (0, 0));
        // An uncharged pipe (the kernel's own) is never refused.
        let mut free = Pipe::new();
        assert_eq!(
            free.write(&[0; PIPE_CAPACITY], false),
            Io::Done(PIPE_CAPACITY)
        );
    }

    #[test]
    fn pipes_read_write_and_hang_up_as_linux() {
        let mut p = Pipe::new();
        let mut buf = [0u8; 8];
        assert_eq!(p.read(&mut buf), Io::WouldBlock, "empty, a writer left");
        assert_eq!(p.poll(true), 0);
        assert_eq!(p.write(b"hello", true), Io::Done(5));
        assert_eq!(p.poll(true), POLLIN | POLLRDNORM);
        assert_eq!(p.read(&mut buf[..3]), Io::Done(3));
        assert_eq!(&buf[..3], b"hel");
        p.unread(b"el");
        assert_eq!(p.read(&mut buf[..4]), Io::Done(4));
        assert_eq!(&buf[..4], b"ello");
        p.write(b"lo", true);
        assert_eq!(p.read(&mut buf), Io::Done(2));
        p.writers = 0;
        assert_eq!(p.read(&mut buf), Io::Done(0), "end of file");
        assert_eq!(p.poll(true), POLLHUP);
        p.readers = 0;
        assert_eq!(p.write(b"x", true), Io::Broken);
        assert_eq!(
            p.write(b"", true),
            Io::Done(0),
            "an empty write is never broken"
        );
        assert_eq!(p.poll(false), POLLOUT | POLLWRNORM | POLLERR);
    }

    #[test]
    fn small_writes_are_atomic_and_large_ones_fill() {
        let mut p = Pipe::new();
        let big = alloc::vec![7u8; PIPE_CAPACITY - 100];
        assert_eq!(p.write(&big, false), Io::Done(PIPE_CAPACITY - 100));
        // 200 bytes do not fit in the 100 left: none go in.
        assert_eq!(p.write(&[1; 200], true), Io::WouldBlock);
        assert_eq!(p.write(&[1; 100], true), Io::Done(100));
        assert_eq!(p.poll(false), 0, "full");
        assert_eq!(p.write(&[1; 1], true), Io::WouldBlock);
        let mut out = alloc::vec![0u8; 5000];
        assert_eq!(p.read(&mut out), Io::Done(5000));
        // A write over PIPE_BUF takes what fits.
        assert_eq!(p.write(&alloc::vec![2u8; 9000], false), Io::Done(5000));
        // So does the tail of one, even under PIPE_BUF.
        p.read(&mut out[..10]);
        assert_eq!(p.write(&[3; 100], false), Io::Done(10));
        assert_eq!(p.len(), PIPE_CAPACITY);
    }

    #[test]
    fn pipes_count_their_wakes_as_linux_wakes() {
        let mut p = Pipe::new();
        let (rd, wr) = (p.rd_wakes, p.wr_wakes);
        p.write(b"x", true);
        assert!(p.rd_wakes.fired_since(&rd, EPOLLIN));
        assert_eq!(p.wr_wakes, wr, "a write wakes only readers");
        let mut b = [0u8; 1];
        p.read(&mut b);
        assert_eq!(
            p.wr_wakes, wr,
            "a read of a pipe that was not full wakes no one"
        );
        p.write(&alloc::vec![0u8; PIPE_CAPACITY], false);
        p.read(&mut b);
        assert!(p.wr_wakes.fired_since(&wr, EPOLLOUT));
        let (rd, wr) = (p.rd_wakes, p.wr_wakes);
        p.readers += 1;
        p.close_end(false);
        assert_eq!((p.rd_wakes, p.wr_wakes), (rd, wr), "a reader is left");
        p.close_end(false);
        assert!(p.rd_wakes.fired_since(&rd, EPOLLIN) && p.wr_wakes.fired_since(&wr, EPOLLOUT));
    }

    #[test]
    fn eventfd_counts_as_linux() {
        let mut c = EventCounter {
            count: 3,
            semaphore: false,
            wakes: Wakes::default(),
        };
        assert_eq!(c.poll(), POLLIN | POLLOUT);
        assert_eq!(c.read(), Some(3));
        assert_eq!(c.read(), None);
        assert_eq!(c.poll(), POLLOUT);
        assert!(c.write(u64::MAX - 1));
        assert_eq!(c.poll(), POLLIN, "at u64::MAX - 1 it is not writable");
        assert!(!c.write(1), "the sum may not reach u64::MAX");
        let mut s = EventCounter {
            count: 2,
            semaphore: true,
            wakes: Wakes::default(),
        };
        assert_eq!((s.read(), s.read(), s.read()), (Some(1), Some(1), None));
    }
}
