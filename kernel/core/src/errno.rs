//! Linux error numbers, as returned (negated) by system calls.
//!
//! Values from Linux `include/uapi/asm-generic/errno-base.h` and
//! `errno.h` at v6.12, which x86-64 uses unchanged.

/// An error a system call returns to user space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Errno {
    EPERM = 1,
    ENOENT = 2,
    ESRCH = 3,
    EINTR = 4,
    EIO = 5,
    ENXIO = 6,
    E2BIG = 7,
    ENOEXEC = 8,
    EBADF = 9,
    ECHILD = 10,
    EAGAIN = 11,
    ENOMEM = 12,
    EACCES = 13,
    EFAULT = 14,
    EBUSY = 16,
    EEXIST = 17,
    EXDEV = 18,
    ENODEV = 19,
    ENOTDIR = 20,
    EISDIR = 21,
    EINVAL = 22,
    EMFILE = 24,
    ENOTTY = 25,
    ETXTBSY = 26,
    EFBIG = 27,
    ENOSPC = 28,
    ESPIPE = 29,
    EROFS = 30,
    EPIPE = 32,
    EDOM = 33,
    ERANGE = 34,
    ENAMETOOLONG = 36,
    ENOLCK = 37,
    ENOSYS = 38,
    ENOTEMPTY = 39,
    ELOOP = 40,
    ENODATA = 61,
    EOVERFLOW = 75,
    ELIBBAD = 80,
    ENOTSOCK = 88,
    EDESTADDRREQ = 89,
    EMSGSIZE = 90,
    EPROTOTYPE = 91,
    ENOPROTOOPT = 92,
    EPROTONOSUPPORT = 93,
    ESOCKTNOSUPPORT = 94,
    EOPNOTSUPP = 95,
    EAFNOSUPPORT = 97,
    EADDRINUSE = 98,
    ECONNRESET = 104,
    ENOBUFS = 105,
    EISCONN = 106,
    ENOTCONN = 107,
    ETOOMANYREFS = 109,
    ETIMEDOUT = 110,
    ECONNREFUSED = 111,
    /// `ERESTARTSYS` (`include/linux/errno.h`, kernel-internal): the call
    /// was interrupted and is restarted if no handler runs, or if the
    /// handler has SA_RESTART; else it is EINTR. Never reaches user space
    /// (ADR 0031).
    ERESTARTSYS = 512,
    /// `ERESTARTNOHAND`: restarted if no handler runs, else EINTR.
    ERESTARTNOHAND = 514,
    /// `ERESTART_RESTARTBLOCK`: if no handler runs, the call becomes
    /// restart_syscall(2), which resumes it from the thread's restart
    /// record; else EINTR (ADR 0033).
    #[allow(non_camel_case_types)] // Linux's name
    ERESTART_RESTARTBLOCK = 516,
}

impl Errno {
    /// The value a system call puts in RAX: `-errno`.
    pub fn to_return(self) -> i64 {
        -(self as i64)
    }

    /// Whether this is a restart request, which the return to user mode
    /// turns into a restart or EINTR.
    pub fn is_restart(self) -> bool {
        matches!(
            self,
            Errno::ERESTARTSYS | Errno::ERESTARTNOHAND | Errno::ERESTART_RESTARTBLOCK
        )
    }
}
