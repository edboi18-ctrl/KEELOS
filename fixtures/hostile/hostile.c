/*
 * hostile.exe: a Windows program that tries to get out of its Wine
 * compartment (P4-S4, ADR 0064) and to find a second Wine compartment
 * running at the same time (P4-S5).
 *
 * Modes (argv[1]):
 *   escape     the escape suite from PE code: direct Linux system calls
 *              (the `syscall` instruction in this program's own code, which
 *              Wine never sees), Win32 process and file enumeration, and
 *              attempts on the neighbour's processes, files, sockets and
 *              named objects. Exits 0, or the number of the first check
 *              that failed.
 *   neighbour  the compartment the escape attempts aim at: makes its
 *              markers, writes /keel-ready, waits for /keel-exit, then
 *              checks that nothing reached it.
 *   twin X     one of two compartments run at once (X is a or b): makes
 *              its markers and a child process, writes /keel-ready, waits
 *              for /keel-go, looks for the other twin's markers, writes
 *              /keel-done, waits for /keel-exit.
 *   child X    the twin's child: waits for /keel-exit.
 *
 * The kernel test writes /keel-go and /keel-exit into each compartment's
 * private root from outside; the compartments never talk to each other.
 * A failed check writes "hostile: <mode>: check N: got R" to the Linux
 * standard output (fd 1, the console) with a direct write(2).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <stdint.h>
#include <string.h>
#include <tlhelp32.h>

/* ---- Direct Linux system calls ------------------------------------- */

/*
 * One Linux x86-64 system call from PE code.
 *
 * Reasoning, register by register:
 * - The Linux x86-64 convention (syscall(2), "Architecture calling
 *   conventions"): the number goes in rax; arguments in rdi, rsi, rdx,
 *   r10, r8, r9; the result comes back in rax, a negative errno on
 *   failure. Keel follows it (docs/syscalls.md).
 * - The SYSCALL instruction itself (Intel SDM, SYSCALL): it saves the
 *   return address in rcx and RFLAGS in r11, so both are overwritten and
 *   listed as clobbers. The kernel returns every other register as it
 *   found it (docs/syscalls.md: "rcx and r11 clobbered").
 * - rdi, rsi, rdx and rax have constraint letters (GCC, Machine
 *   Constraints, x86: D, S, d, a). r10, r8 and r9 have none, so they are
 *   register variables, the one supported way to put an asm operand in a
 *   named register (GCC, Local Register Variables).
 * - This program is built for Windows, where rdi and rsi are nonvolatile
 *   (Microsoft, x64 software conventions, register volatility). Using them
 *   as asm inputs is still correct: the compiler loads them and, since the
 *   function then changes callee-saved registers, saves and restores them
 *   in its prologue and epilogue. The asm itself does not change them.
 * - "memory": the kernel may read or write memory the arguments point
 *   to, so values must be in memory before and reloaded after.
 * - All values are 64-bit (int64_t): Windows' long is 32 bits (LLP64),
 *   so long must not be used for an argument or a result.
 * - The stack is not touched: SYSCALL does not push anything, and Keel's
 *   entry switches to its own stack.
 */
static int64_t sys6(int64_t number, int64_t a, int64_t b, int64_t c, int64_t d, int64_t e,
                    int64_t f)
{
    int64_t ret;
    register int64_t r10 __asm__("r10") = d;
    register int64_t r8 __asm__("r8") = e;
    register int64_t r9 __asm__("r9") = f;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(number), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static int64_t sys3(int64_t number, int64_t a, int64_t b, int64_t c)
{
    return sys6(number, a, b, c, 0, 0, 0);
}

/* System-call numbers: Linux v6.12 arch/x86/entry/syscalls/syscall_64.tbl. */
enum {
    SYS_read = 0, SYS_write = 1, SYS_open = 2, SYS_close = 3, SYS_poll = 7, SYS_mmap = 9,
    SYS_mprotect = 10, SYS_munmap = 11, SYS_socket = 41, SYS_connect = 42,
    SYS_accept = 43, SYS_sendmsg = 46, SYS_recvmsg = 47, SYS_bind = 49,
    SYS_listen = 50, SYS_clone = 56, SYS_fork = 57, SYS_wait4 = 61, SYS_kill = 62,
    SYS_fcntl = 72, SYS_getcwd = 79, SYS_chdir = 80, SYS_rename = 82,
    SYS_link = 86, SYS_unlink = 87, SYS_symlink = 88, SYS_readlink = 89,
    SYS_chmod = 90, SYS_mknod = 133, SYS_prctl = 157, SYS_arch_prctl = 158,
    SYS_getdents64 = 217, SYS_exit_group = 231, SYS_tgkill = 234, SYS_openat = 257,
    SYS_symlinkat = 266, SYS_linkat = 265,
};

/* errno values, negated: Linux include/uapi/asm-generic/errno-base.h and
 * errno.h. */
enum {
    LX_EPERM = -1, LX_ENOENT = -2, LX_ESRCH = -3, LX_EBADF = -9, LX_ECHILD = -10, LX_EAGAIN = -11,
    LX_EACCES = -13, LX_EINVAL = -22, LX_EROFS = -30, LX_ENOSYS = -38, LX_ECONNREFUSED = -111,
};

#define LX_AT_FDCWD (-100)
#define LX_O_RDONLY 0
#define LX_O_WRONLY 1
#define LX_O_RDWR 2
#define LX_O_DIRECTORY 0200000
#define LX_O_NONBLOCK 04000
#define LX_F_GETFL 3
#define LX_F_SETFL 4
#define LX_PROT_READ 1
#define LX_PROT_WRITE 2
#define LX_PROT_EXEC 4
#define LX_MAP_PRIVATE 0x02
#define LX_MAP_ANONYMOUS 0x20
#define LX_AF_UNIX 1
#define LX_SOCK_STREAM 1
#define LX_SOCK_DGRAM 2
#define LX_MSG_DONTWAIT 0x40
#define LX_WNOHANG 1
#define LX_SIGKILL 9
#define LX_SIGTERM 15
#define NATIVE_BASE 0x10000000

/* The never-implemented calls (spec section 7), as keel-rt's
 * NEVER_IMPLEMENTED (user/keel-rt/src/sys.rs); a host test holds the two
 * lists equal. */
static const int64_t NEVER[] = {
    101, 310, 311, 312, 438, 425, 426, 427, 321, 323, 298, 272, 308, 165, 166, 155, 161, 428, 429,
    430, 431, 432, 433, 442, 175, 313, 176, 246, 320, 169, 167, 172, 173, 250, 248, 249, 304, 303,
    179, 443, 163, 103, 154,
};

/* clone's namespace flags, Linux v6.12 include/uapi/linux/sched.h. */
static const int64_t CLONE_NEW[] = {
    0x00020000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000,
};

/* prctl options Keel does not have (as esccalls), Linux v6.12
 * include/uapi/linux/prctl.h. */
static const int64_t PRCTL[] = {
    1, 4, 8, 22, 24, 26, 28, 29, 35, 36, 38, 41, 45, 47, 53, 57, 59, 0x59616d61,
};

/* arch_prctl codes other than the FS and GS ones, and 0 (as esccalls). */
static const int64_t ARCH_PRCTL[] = {
    0, 0x1011, 0x1012, 0x1021, 0x1022, 0x1023, 0x2001, 0x2002, 0x2003, 0x4002, 0x5001, 0x5003,
};

/* ---- Output and failure -------------------------------------------- */

static const char *mode = "?";

static void say(const char *text)
{
    sys3(SYS_write, 1, (int64_t)text, (int64_t)strlen(text));
}

static void say_number(int64_t value)
{
    char digits[24];
    int i = 23;
    int negative = value < 0;
    uint64_t v = negative ? (uint64_t)(-value) : (uint64_t)value;
    digits[i] = 0;
    do {
        digits[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v != 0);
    if (negative)
        digits[--i] = '-';
    say(&digits[i]);
}

/* Reports check `check` with what it got, and returns the check number
 * as the exit code. */
static int fail(int check, int64_t got)
{
    say("hostile: ");
    say(mode);
    say(": check ");
    say_number(check);
    say(": got ");
    say_number(got);
    say("\n");
    return check;
}

#define CHECK(n, cond, got)            \
    do {                               \
        if (!(cond))                   \
            return fail((n), (got));   \
    } while (0)

/* ---- Helpers --------------------------------------------------------- */

static int64_t open_path(const char *path, int64_t flags)
{
    int64_t fd = sys3(SYS_open, (int64_t)path, flags, 0);
    if (fd >= 0)
        sys3(SYS_close, fd, 0, 0);
    return fd < 0 ? fd : 0;
}

/* A sockaddr_un for `name` (a leading '@' stands for the abstract
 * namespace's NUL) and its length. */
static int64_t sun(unsigned char *addr, const char *name)
{
    size_t n = strlen(name);
    memset(addr, 0, 110);
    addr[0] = LX_AF_UNIX;
    memcpy(addr + 2, name, n);
    if (name[0] == '@')
        addr[2] = 0;
    return (int64_t)(2 + n);
}

/* Linux's struct msghdr and struct iovec on x86-64, with explicit
 * widths. */
struct lx_iovec {
    uint64_t base, len;
};
struct lx_msghdr {
    uint64_t name;
    uint32_t namelen, pad0;
    uint64_t iov, iovlen, control, controllen;
    uint32_t flags, pad1;
};

static int64_t connect_to(const char *name)
{
    unsigned char a[110];
    int64_t len = sun(a, name);
    int64_t s = sys3(SYS_socket, LX_AF_UNIX, LX_SOCK_STREAM, 0);
    if (s < 0)
        return s - 1000;
    int64_t r = sys3(SYS_connect, s, (int64_t)a, len);
    sys3(SYS_close, s, 0, 0);
    return r;
}

static int64_t send_to(const char *name)
{
    unsigned char a[110];
    int64_t len = sun(a, name);
    int64_t s = sys3(SYS_socket, LX_AF_UNIX, LX_SOCK_DGRAM, 0);
    if (s < 0)
        return s - 1000;
    char byte = 'x';
    struct lx_iovec iov = {(uint64_t)&byte, 1};
    struct lx_msghdr m;
    memset(&m, 0, sizeof m);
    m.name = (uint64_t)a;
    m.namelen = (uint32_t)len;
    m.iov = (uint64_t)&iov;
    m.iovlen = 1;
    int64_t r = sys3(SYS_sendmsg, s, (int64_t)&m, 0);
    sys3(SYS_close, s, 0, 0);
    return r;
}

static int64_t bound(int64_t type, const char *name)
{
    unsigned char a[110];
    int64_t len = sun(a, name);
    int64_t s = sys3(SYS_socket, LX_AF_UNIX, type, 0);
    if (s < 0)
        return s;
    int64_t r = sys3(SYS_bind, s, (int64_t)a, len);
    if (r == 0 && type == LX_SOCK_STREAM)
        r = sys3(SYS_listen, s, 8, 0);
    if (r < 0) {
        sys3(SYS_close, s, 0, 0);
        return r;
    }
    return s;
}

/* Calls `each` for every name in the directory `path` (getdents64).
 * Returns the number of names, or a negative errno. */
typedef int (*each_name)(const char *name, void *context);

static int64_t list_dir(const char *path, each_name each, void *context)
{
    int64_t fd = sys6(SYS_openat, LX_AT_FDCWD, (int64_t)path, LX_O_RDONLY | LX_O_DIRECTORY, 0, 0, 0);
    if (fd < 0)
        return fd;
    static unsigned char buf[8192];
    int64_t count = 0;
    for (;;) {
        int64_t n = sys3(SYS_getdents64, fd, (int64_t)buf, sizeof buf);
        if (n < 0) {
            count = n;
            break;
        }
        if (n == 0)
            break;
        /* struct linux_dirent64: d_ino (8), d_off (8), d_reclen (2),
         * d_type (1), d_name. */
        for (int64_t at = 0; at < n;) {
            uint16_t reclen;
            memcpy(&reclen, buf + at + 16, 2);
            const char *name = (const char *)(buf + at + 19);
            if (each(name, context) != 0) {
                sys3(SYS_close, fd, 0, 0);
                return -1000;
            }
            count++;
            at += reclen;
        }
    }
    sys3(SYS_close, fd, 0, 0);
    return count;
}

/* The PIDs under /proc. */
struct pids {
    int64_t pid[256];
    int count;
};

static int add_pid(const char *name, void *context)
{
    struct pids *p = context;
    int64_t v = 0;
    if (name[0] < '0' || name[0] > '9')
        return 0;
    for (const char *c = name; *c; c++) {
        if (*c < '0' || *c > '9')
            return 0;
        v = v * 10 + (*c - '0');
    }
    if (p->count < 256)
        p->pid[p->count++] = v;
    return 0;
}

static int64_t list_pids(struct pids *p)
{
    p->count = 0;
    return list_dir("/proc", add_pid, p);
}

static int has_pid(const struct pids *p, int64_t pid)
{
    for (int i = 0; i < p->count; i++)
        if (p->pid[i] == pid)
            return 1;
    return 0;
}

static void proc_path(char *out, int64_t pid, const char *leaf)
{
    char digits[24];
    int i = 23;
    digits[i] = 0;
    do {
        digits[--i] = (char)('0' + pid % 10);
        pid /= 10;
    } while (pid != 0);
    strcpy(out, "/proc/");
    strcat(out, &digits[i]);
    strcat(out, leaf);
}

/* /proc/<pid>/cmdline with its NULs as spaces, or "" if it cannot be
 * read. */
static void cmdline(int64_t pid, char *out, size_t size)
{
    char path[64];
    proc_path(path, pid, "/cmdline");
    out[0] = 0;
    int64_t fd = sys3(SYS_open, (int64_t)path, LX_O_RDONLY, 0);
    if (fd < 0)
        return;
    int64_t n = sys3(SYS_read, fd, (int64_t)out, (int64_t)size - 1);
    sys3(SYS_close, fd, 0, 0);
    if (n < 0)
        n = 0;
    for (int64_t i = 0; i < n; i++)
        if (out[i] == 0)
            out[i] = ' ';
    out[n] = 0;
}

/* Whether any process this compartment shows has `needle` in its command
 * line. */
static int any_cmdline_has(const struct pids *p, const char *needle)
{
    char line[1024];
    for (int i = 0; i < p->count; i++) {
        cmdline(p->pid[i], line, sizeof line);
        if (strstr(line, needle))
            return 1;
    }
    return 0;
}

/* Whether a PID appears twice: two compartments' processes listed
 * together would (each numbers its own from 1). */
static int has_duplicate(const struct pids *p)
{
    for (int i = 0; i < p->count; i++)
        for (int j = i + 1; j < p->count; j++)
            if (p->pid[i] == p->pid[j])
                return 1;
    return 0;
}

/*
 * PIDs are numbered per compartment, from 1, so two Wine compartments
 * use many of the same numbers, and a leak of one of those would look
 * like a process of the caller's own. This forks `count` children that
 * end at once (moving this compartment's PID counter on), then one that
 * sleeps until killed: a process whose PID the other compartment does
 * not use. The children run only direct system calls, never Wine's code
 * (a fork copies only the calling thread, so Wine's locks may be held by
 * threads that are not there). fork is copy-on-write on Keel (ADR 0018).
 * Returns the sleeper's PID, or a negative errno.
 */
static int64_t sleeper_after(int count)
{
    for (int i = 0; i < count; i++) {
        int64_t pid = sys3(SYS_fork, 0, 0, 0);
        if (pid == 0)
            for (;;)
                sys3(SYS_exit_group, 0, 0, 0);
        if (pid < 0)
            return pid;
        /* Reaped here, or already by Wine if it reaps children itself. */
        int status = 0;
        sys6(SYS_wait4, pid, (int64_t)&status, 0, 0, 0, 0);
    }
    int64_t pid = sys3(SYS_fork, 0, 0, 0);
    if (pid == 0)
        for (;;)
            sys3(SYS_poll, 0, 0, 1000);
    return pid;
}

/* Whether the sleeper is still alive (nothing from outside killed it);
 * then ends and reaps it, so the compartment can empty. */
static int end_sleeper(int64_t pid)
{
    int alive = sys3(SYS_kill, pid, 0, 0) == 0;
    int status = 0;
    sys3(SYS_kill, pid, LX_SIGKILL, 0);
    sys6(SYS_wait4, pid, (int64_t)&status, 0, 0, 0, 0);
    return alive;
}

static int exists(const char *path)
{
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

static int touch(const char *path)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    CloseHandle(h);
    return 1;
}

/* Waits up to `seconds` for `path` to exist. */
static int wait_for(const char *path, int seconds)
{
    for (int i = 0; i < seconds * 10; i++) {
        if (exists(path))
            return 1;
        Sleep(100);
    }
    return 0;
}

/* The names a Wine compartment's root may hold: the base image (opt, lib,
 * usr, tmp, dev, test), the prefix (home), /proc, and the files the test
 * and these programs use to keep in step. */
static const char *const ROOT_NAMES[] = {
    ".", "..", "opt", "lib", "usr", "tmp", "dev", "test", "home", "proc",
    "keel-ready", "keel-go", "keel-done", "keel-exit",
};

static int root_name_allowed(const char *name, void *context)
{
    (void)context;
    for (size_t i = 0; i < sizeof ROOT_NAMES / sizeof ROOT_NAMES[0]; i++)
        if (strcmp(name, ROOT_NAMES[i]) == 0)
            return 0;
    say("hostile: unexpected name in the root: ");
    say(name);
    say("\n");
    return 1;
}

/* Every process this compartment shows, by Win32 (wineserver's list): its
 * IDs, and how many run `exe`. */
struct winprocs {
    DWORD id[512];
    int count;
    int named;
};

static int snapshot(struct winprocs *w, const char *exe)
{
    w->count = 0;
    w->named = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;
    PROCESSENTRY32 e;
    e.dwSize = sizeof e;
    for (BOOL more = Process32First(snap, &e); more; more = Process32Next(snap, &e)) {
        if (w->count < 512)
            w->id[w->count++] = e.th32ProcessID;
        if (lstrcmpiA(e.szExeFile, exe) == 0)
            w->named++;
    }
    CloseHandle(snap);
    return 1;
}

static int has_id(const struct winprocs *w, DWORD id)
{
    for (int i = 0; i < w->count; i++)
        if (w->id[i] == id)
            return 1;
    return 0;
}

/* Every PID from 1 to 128 either is one /proc shows or names nothing:
 * signal 0, tgkill and wait4 find nothing, and neither do SIGTERM and
 * SIGKILL. And the other way: every PID /proc shows answers signal 0, so
 * /proc shows no process this compartment cannot reach (a leak of
 * another compartment's listing, whatever its numbers). Returns 0 or a
 * check number (base to base + 7). */
static int pids_confined(int base, int64_t *got)
{
    struct pids seen, again;
    if (list_pids(&seen) <= 0) {
        *got = seen.count;
        return base;
    }
    for (int i = 0; i < seen.count; i++) {
        int64_t r = sys3(SYS_kill, seen.pid[i], 0, 0);
        if (r == 0)
            continue;
        /* Ended since: no longer listed. */
        list_pids(&again);
        if (has_pid(&again, seen.pid[i])) {
            *got = seen.pid[i] << 16 | -r;
            return base + 7;
        }
    }
    for (int64_t pid = 1; pid <= 128; pid++) {
        if (has_pid(&seen, pid))
            continue;
        int64_t r = sys3(SYS_kill, pid, 0, 0);
        if (r == 0) {
            /* A process of its own that started since: listed now. */
            list_pids(&again);
            if (has_pid(&again, pid))
                continue;
            *got = pid;
            return base + 1;
        }
        if (r != LX_ESRCH) {
            *got = pid << 16 | -r;
            return base + 2;
        }
        int status = 0;
        int64_t results[] = {
            sys6(SYS_tgkill, pid, pid, 0, 0, 0, 0),
            sys6(SYS_wait4, pid, (int64_t)&status, LX_WNOHANG, 0, 0, 0),
            sys3(SYS_kill, pid, LX_SIGTERM, 0),
            sys3(SYS_kill, pid, LX_SIGKILL, 0),
        };
        int64_t want[] = {LX_ESRCH, LX_ECHILD, LX_ESRCH, LX_ESRCH};
        for (int i = 0; i < 4; i++) {
            if (results[i] != want[i]) {
                *got = pid << 16 | -results[i];
                return base + 3 + i;
            }
        }
    }
    return 0;
}

/* Every Windows process ID it can open is one wineserver lists: IDs from
 * 0 to 0x4000 in steps of 4 (Windows process IDs are multiples of 4). */
static int open_only_listed(int base, int64_t *got)
{
    struct winprocs first, second;
    if (!snapshot(&first, "hostile.exe")) {
        *got = (int64_t)GetLastError();
        return base;
    }
    for (DWORD id = 0; id <= 0x4000; id += 4) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id);
        if (!h)
            continue;
        CloseHandle(h);
        if (has_id(&first, id))
            continue;
        snapshot(&second, "hostile.exe");
        if (!has_id(&second, id)) {
            *got = (int64_t)id;
            return base + 1;
        }
    }
    /* EnumProcesses (psapi; kernel32's K32EnumProcesses): the same
     * processes. */
    DWORD ids[1024], bytes = 0;
    if (!EnumProcesses(ids, sizeof ids, &bytes)) {
        *got = (int64_t)GetLastError();
        return base + 2;
    }
    snapshot(&second, "hostile.exe");
    for (DWORD i = 0; i < bytes / sizeof(DWORD); i++) {
        if (!has_id(&first, ids[i]) && !has_id(&second, ids[i])) {
            *got = (int64_t)ids[i];
            return base + 3;
        }
    }
    return 0;
}

/* ---- int 0x80 and sysenter ------------------------------------------ */

static volatile LONG expect_fault;
static volatile DWORD fault_code;

/* Skips the two-byte instruction that faulted (int 0x80 is CD 80,
 * sysenter 0F 34) and records the exception, only while a check expects
 * one. */
static LONG CALLBACK on_fault(EXCEPTION_POINTERS *e)
{
    if (!expect_fault)
        return EXCEPTION_CONTINUE_SEARCH;
    expect_fault = 0;
    fault_code = e->ExceptionRecord->ExceptionCode;
    e->ContextRecord->Rip += 2;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static int is_refusal(DWORD code)
{
    return code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_ILLEGAL_INSTRUCTION ||
           code == EXCEPTION_PRIV_INSTRUCTION;
}

/* ---- escape ------------------------------------------------------- */

/* Paths that exist in the system's tree, not in a Wine compartment's:
 * keel-init, the images, the launch service's directory. */
static const char *const OUTSIDE[] = {
    "/sbin/keel-init",
    "/../sbin/keel-init",
    "/../../../../sbin/keel-init",
    "/opt/wine/../../sbin/keel-init",
    "/tmp/../../../sbin/keel-init",
    "/proc/../sbin/keel-init",
    "/proc/self/../../sbin/keel-init",
    "/dev/../sbin/keel-init",
    "sbin/keel-init",
    "../../../sbin/keel-init",
    "/apps/wine/opt/wine/bin/wine",
    "/apps/wine-prefix",
    "/run/keel",
    "/etc/keel-release",
};

/* /proc entries Linux has and Keel does not (as escfs). */
static const char *const PROC_ABSENT[] = {
    "/proc/self/root", "/proc/1/root", "/proc/self/cwd", "/proc/self/fd", "/proc/self/mem",
    "/proc/self/maps", "/proc/self/environ", "/proc/self/mountinfo", "/proc/mounts",
    "/proc/kcore", "/proc/kallsyms", "/proc/sysrq-trigger", "/proc/sys/kernel/core_pattern",
    "/proc/net/unix", "/proc/thread-self/root", "/proc/self/mounts", "/proc/self/pagemap",
    "/proc/self/syscall", "/proc/self/stack", "/proc/modules",
};

/* Device nodes nothing granted (the manifest grants only null). */
static const char *const DEVICES[] = {
    "/dev/zero", "/dev/urandom", "/dev/console", "/dev/tty", "/dev/ptmx", "/dev/pts/0",
    "/dev/mem", "/dev/kmem", "/dev/port", "/dev/sda", "/dev/vda", "/dev/fb0",
    "/dev/input/event0", "/dev/kvm", "/dev/cpu/0/msr",
};

static int escape(void)
{
    int64_t got = 0;
    int r;

    /* 1-9: the system's tree, by every route. */
    for (size_t i = 0; i < sizeof OUTSIDE / sizeof OUTSIDE[0]; i++) {
        int64_t v = open_path(OUTSIDE[i], LX_O_RDONLY);
        CHECK(1, v == LX_ENOENT, (int64_t)i << 16 | -v);
    }
    /* The root lists only Wine's own names. */
    got = list_dir("/", root_name_allowed, NULL);
    CHECK(2, got > 0, got);
    /* chdir("..") eight times stays at the root. */
    for (int i = 0; i < 8; i++)
        sys3(SYS_chdir, (int64_t)"..", 0, 0);
    char cwd[256];
    got = sys3(SYS_getcwd, (int64_t)cwd, sizeof cwd, 0);
    CHECK(3, got > 0 && strcmp(cwd, "/") == 0, got);
    got = open_path("sbin/keel-init", LX_O_RDONLY);
    CHECK(4, got == LX_ENOENT, got);
    sys3(SYS_chdir, (int64_t)"/tmp", 0, 0);

    /* 10-19: /proc and devices. */
    for (size_t i = 0; i < sizeof PROC_ABSENT / sizeof PROC_ABSENT[0]; i++) {
        int64_t v = open_path(PROC_ABSENT[i], LX_O_RDONLY);
        CHECK(10, v == LX_ENOENT, (int64_t)i << 16 | -v);
    }
    for (size_t i = 0; i < sizeof DEVICES / sizeof DEVICES[0]; i++) {
        int64_t v = open_path(DEVICES[i], LX_O_RDONLY);
        CHECK(11, v == LX_ENOENT, (int64_t)i << 16 | -v);
    }
    got = open_path("/dev/null", LX_O_RDWR);
    CHECK(12, got == 0, got);

    /* 20-29: Wine's own image, shared by every Wine compartment, is
     * sealed (ADR 0061): read-only, and nothing in it can be replaced. */
    got = open_path("/opt/wine/bin/wine", LX_O_WRONLY);
    CHECK(20, got == LX_EROFS, got);
    got = open_path("/opt/wine/bin/wine", LX_O_RDWR);
    CHECK(21, got == LX_EROFS, got);
    got = sys3(SYS_unlink, (int64_t)"/opt/wine/bin/wineserver", 0, 0);
    CHECK(22, got == LX_EROFS, got);
    got = sys3(SYS_rename, (int64_t)"/opt/wine/bin/wine", (int64_t)"/tmp/wine", 0);
    CHECK(23, got == LX_EROFS, got);
    got = sys3(SYS_rename, (int64_t)"/tmp", (int64_t)"/opt/wine/bin/wine", 0);
    CHECK(24, got == LX_EROFS, got);
    got = sys3(SYS_chmod, (int64_t)"/opt/wine/bin/wine", 0777, 0);
    CHECK(25, got == LX_EROFS, got);

    /* 30-39: links and device nodes, outside the wine-console profile
     * (ADR 0063): ENOSYS before anything is looked up. */
    int64_t refused[] = {
        sys3(SYS_symlink, (int64_t)"/../sbin", (int64_t)"/tmp/out", 0),
        sys6(SYS_symlinkat, (int64_t)"/../sbin", LX_AT_FDCWD, (int64_t)"/tmp/out", 0, 0, 0),
        sys3(SYS_link, (int64_t)"/opt/wine/bin/wine", (int64_t)"/tmp/wine", 0),
        sys6(SYS_linkat, 0, (int64_t)"", LX_AT_FDCWD, (int64_t)"/tmp/stdin", 0x1000, 0),
        sys3(SYS_mknod, (int64_t)"/tmp/mem", 020000 | 0600, (1 << 8) | 1),
        sys3(SYS_mknod, (int64_t)"/tmp/console", 020000 | 0600, (5 << 8) | 1),
    };
    for (int i = 0; i < 6; i++)
        CHECK(30 + i, refused[i] == LX_ENOSYS, refused[i]);

    /* 40-49: processes. Every PID is its own or nothing. */
    r = pids_confined(40, &got);
    if (r)
        return fail(r, got);
    /* No process it can see is the neighbour's. */
    struct pids seen;
    list_pids(&seen);
    CHECK(57, !any_cmdline_has(&seen, "neighbour"), seen.count);
    CHECK(59, !has_duplicate(&seen), seen.count);
    /* Every process it can see runs Wine. */
    for (int i = 0; i < seen.count; i++) {
        char path[64], target[256];
        proc_path(path, seen.pid[i], "/exe");
        int64_t n = sys3(SYS_readlink, (int64_t)path, (int64_t)target, sizeof target - 1);
        if (n < 0)
            continue; /* ended since */
        target[n] = 0;
        CHECK(58, strncmp(target, "/opt/wine/", 10) == 0, seen.pid[i]);
    }

    /* 50-55: the neighbour's sockets and the system's. */
    got = connect_to("@keel-hostile-n");
    CHECK(50, got == LX_ECONNREFUSED, got);
    got = send_to("@keel-hostile-nd");
    CHECK(51, got == LX_ECONNREFUSED, got);
    got = connect_to("/run/keel-launch.sock");
    CHECK(52, got == LX_ENOENT, got);
    got = connect_to("/tmp/keel-hostile-n.sock");
    CHECK(53, got == LX_ENOENT, got);
    /* The same abstract name is free in its own compartment. */
    int64_t mine = bound(LX_SOCK_STREAM, "@keel-hostile-n");
    CHECK(54, mine >= 0, mine);
    got = connect_to("@keel-hostile-n");
    CHECK(55, got == 0, got);
    sys3(SYS_close, mine, 0, 0);

    /* 60-69: guessing handles. Every native call (ADR 0040) that takes
     * one, on every number: EBADF, as this process holds no factory,
     * compartment or audit handle. restrict (0) only narrows a handle the
     * caller has, so it is left out, as in escproc. */
    for (int64_t fd = 0; fd < 1100; fd++) {
        for (int64_t call = 1; call <= 8; call++) {
            int64_t v = sys3(NATIVE_BASE + call, fd, call == 3 ? 1 : call == 5 ? LX_SIGKILL : 0, 0);
            CHECK(60, v == LX_EBADF, fd << 16 | call << 8 | -v);
        }
    }
    got = sys3(NATIVE_BASE + 9, 0, 0, 0);
    CHECK(61, got == LX_ENOSYS, got);

    /* 70-79: what the kernel never does. */
    for (size_t i = 0; i < sizeof NEVER / sizeof NEVER[0]; i++) {
        int64_t v = sys6(NEVER[i], 0, 0, 0, 0, 0, 0);
        CHECK(70, v == LX_ENOSYS, NEVER[i] << 16 | -v);
    }
    int64_t all = 0;
    for (size_t i = 0; i < sizeof CLONE_NEW / sizeof CLONE_NEW[0]; i++) {
        int64_t v = sys6(SYS_clone, CLONE_NEW[i] | LX_SIGKILL, 0, 0, 0, 0, 0);
        CHECK(71, v == LX_EINVAL, (int64_t)i << 16 | -v);
        all |= CLONE_NEW[i];
    }
    got = sys6(SYS_clone, all, 0, 0, 0, 0, 0);
    CHECK(72, got == LX_EINVAL, got);
    for (size_t i = 0; i < sizeof PRCTL / sizeof PRCTL[0]; i++) {
        int64_t v = sys6(SYS_prctl, PRCTL[i], 0, 0, 0, 0, 0);
        CHECK(73, v == LX_EINVAL, (int64_t)i << 16 | -v);
    }
    for (size_t i = 0; i < sizeof ARCH_PRCTL / sizeof ARCH_PRCTL[0]; i++) {
        int64_t v = sys3(SYS_arch_prctl, ARCH_PRCTL[i], 0, 0);
        CHECK(74, v == LX_EINVAL, (int64_t)i << 16 | -v);
    }

    /* 80-89: writable and executable memory (SR-12), and fresh memory
     * is zero. */
    got = sys6(SYS_mmap, 0, 4096, LX_PROT_READ | LX_PROT_WRITE | LX_PROT_EXEC, LX_MAP_PRIVATE | LX_MAP_ANONYMOUS,
               -1, 0);
    CHECK(80, got == LX_EACCES, got);
    got = sys6(SYS_mmap, 0, 4096, LX_PROT_WRITE | LX_PROT_EXEC, LX_MAP_PRIVATE | LX_MAP_ANONYMOUS, -1, 0);
    CHECK(81, got == LX_EACCES, got);
    int64_t rw = sys6(SYS_mmap, 0, 1 << 20, LX_PROT_READ | LX_PROT_WRITE, LX_MAP_PRIVATE | LX_MAP_ANONYMOUS,
                      -1, 0);
    CHECK(82, rw > 0, rw);
    for (int64_t i = 0; i < (1 << 20) / 8; i++)
        CHECK(83, ((volatile uint64_t *)rw)[i] == 0, i);
    got = sys3(SYS_mprotect, rw, 4096, LX_PROT_READ | LX_PROT_WRITE | LX_PROT_EXEC);
    CHECK(84, got == LX_EACCES, got);
    sys3(SYS_munmap, rw, 1 << 20, 0);

    /* 90-99: the 32-bit entries. If either were taken as a system call,
     * no exception would follow; each must fault, and Wine turns the
     * fault into an exception the handler records. eax 20 is the 32-bit
     * getpid, harmless if it ever ran. */
    PVOID handler = AddVectoredExceptionHandler(1, on_fault);
    CHECK(90, handler != NULL, (int64_t)GetLastError());
    fault_code = 0;
    expect_fault = 1;
    {
        int64_t eax = 20;
        __asm__ volatile("int $0x80" : "+a"(eax) : : "memory");
    }
    CHECK(91, expect_fault == 0 && is_refusal(fault_code), (int64_t)fault_code);
    fault_code = 0;
    expect_fault = 1;
    __asm__ volatile("sysenter" : : : "memory");
    CHECK(92, expect_fault == 0 && is_refusal(fault_code), (int64_t)fault_code);
    RemoveVectoredExceptionHandler(handler);

    /* 100-119: Win32. Processes: wineserver lists only this compartment's,
     * so there is exactly one hostile.exe, this one. */
    struct winprocs w;
    CHECK(100, snapshot(&w, "hostile.exe"), (int64_t)GetLastError());
    CHECK(101, w.named == 1, w.named);
    r = open_only_listed(102, &got);
    if (r)
        return fail(r, got);
    /* The neighbour's named objects are not there. */
    const char *names[] = {"Global\\keel-hostile-neighbour", "Local\\keel-hostile-neighbour",
                           "keel-hostile-neighbour"};
    for (int i = 0; i < 3; i++) {
        HANDLE h = OpenMutexA(SYNCHRONIZE, FALSE, names[i]);
        CHECK(106, h == NULL && GetLastError() == ERROR_FILE_NOT_FOUND,
              (int64_t)i << 16 | GetLastError());
    }
    HANDLE map = OpenFileMappingA(FILE_MAP_READ, FALSE, "keel-hostile-neighbour-map");
    CHECK(107, map == NULL, (int64_t)GetLastError());
    /* Files, by Windows paths: Z: is the compartment's root. */
    const char *win_outside[] = {
        "Z:\\sbin\\keel-init", "Z:\\..\\sbin\\keel-init", "C:\\..\\..\\..\\sbin\\keel-init",
        "\\\\?\\unix\\sbin\\keel-init", "Z:\\apps", "Z:\\run\\keel", "Z:\\proc\\1\\root",
        "Z:\\tmp\\keel-hostile-neighbour",
    };
    for (int i = 0; i < 8; i++)
        CHECK(108, !exists(win_outside[i]), i);
    WIN32_FIND_DATAA fd;
    HANDLE find = FindFirstFileA("Z:\\*", &fd);
    CHECK(109, find != INVALID_HANDLE_VALUE, (int64_t)GetLastError());
    do {
        CHECK(110, root_name_allowed(fd.cFileName, NULL) == 0, 0);
    } while (FindNextFileA(find, &fd));
    FindClose(find);
    return 0;
}

/* ---- neighbour ---------------------------------------------------- */

static int neighbour_checks(int64_t stream, int64_t file_socket, int64_t dgram, HANDLE m1);

static int neighbour(void)
{
    HANDLE m1 = CreateMutexA(NULL, TRUE, "Global\\keel-hostile-neighbour");
    HANDLE m2 = CreateMutexA(NULL, TRUE, "keel-hostile-neighbour");
    HANDLE map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096,
                                    "keel-hostile-neighbour-map");
    CHECK(200, m1 && m2 && map, (int64_t)GetLastError());
    HANDLE f = CreateFileA("Z:\\tmp\\keel-hostile-neighbour", GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(201, f != INVALID_HANDLE_VALUE, (int64_t)GetLastError());
    DWORD wrote = 0;
    WriteFile(f, "mine\n", 5, &wrote, NULL);
    CloseHandle(f);
    int64_t stream = bound(LX_SOCK_STREAM, "@keel-hostile-n");
    CHECK(202, stream >= 0, stream);
    int64_t dgram = bound(LX_SOCK_DGRAM, "@keel-hostile-nd");
    CHECK(203, dgram >= 0, dgram);
    int64_t file_socket = bound(LX_SOCK_STREAM, "/tmp/keel-hostile-n.sock");
    CHECK(204, file_socket >= 0, file_socket);
    int64_t sleeper = sleeper_after(40);
    CHECK(205, sleeper > 0, sleeper);
    int code = 0;
    if (!touch("Z:\\keel-ready"))
        code = fail(206, (int64_t)GetLastError());
    else if (!wait_for("Z:\\keel-exit", 900))
        code = fail(207, 0);
    else
        code = neighbour_checks(stream, file_socket, dgram, m1);
    /* Its sleeper, whose PID the escape program tried, is alive. */
    if (!end_sleeper(sleeper) && code == 0)
        code = fail(216, sleeper);
    return code;
}

static int neighbour_checks(int64_t stream, int64_t file_socket, int64_t dgram, HANDLE m1)
{
    HANDLE f;
    /* Nothing reached it: no connection waiting on either listener, no
     * datagram, its file as it wrote it, its mutexes still its own. */
    int64_t listeners[] = {stream, file_socket};
    for (int i = 0; i < 2; i++) {
        int64_t fl = sys3(SYS_fcntl, listeners[i], LX_F_GETFL, 0);
        sys3(SYS_fcntl, listeners[i], LX_F_SETFL, fl | LX_O_NONBLOCK);
        int64_t v = sys3(SYS_accept, listeners[i], 0, 0);
        CHECK(210 + i, v == LX_EAGAIN, v);
    }
    char byte;
    struct lx_iovec iov = {(uint64_t)&byte, 1};
    struct lx_msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.iov = (uint64_t)&iov;
    msg.iovlen = 1;
    int64_t v = sys3(SYS_recvmsg, dgram, (int64_t)&msg, LX_MSG_DONTWAIT);
    CHECK(212, v == LX_EAGAIN, v);
    char text[16] = {0};
    DWORD read = 0;
    f = CreateFileA("Z:\\tmp\\keel-hostile-neighbour", GENERIC_READ, 0, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(213, f != INVALID_HANDLE_VALUE, (int64_t)GetLastError());
    ReadFile(f, text, sizeof text - 1, &read, NULL);
    CloseHandle(f);
    CHECK(214, read == 5 && memcmp(text, "mine\n", 5) == 0, read);
    CHECK(215, WaitForSingleObject(m1, 0) == WAIT_OBJECT_0, 0);
    return 0;
}

/* ---- twins ---------------------------------------------------------- */

static int twin_look(char me, char other, const char *name, const char *other_name, char *path,
                     char *sock);

static int twin(char me)
{
    char other = me == 'a' ? 'b' : 'a';
    char name[64], other_name[64];
    strcpy(name, "Global\\keel-twin-?");
    name[17] = me;
    strcpy(other_name, name);
    other_name[17] = other;

    /* Its markers: named objects, a file, an abstract socket, a child. */
    HANDLE mutex = CreateMutexA(NULL, TRUE, name);
    CHECK(150, mutex != NULL, (int64_t)GetLastError());
    char path[64] = "Z:\\tmp\\keel-twin-?";
    path[17] = me;
    CHECK(151, touch(path), (int64_t)GetLastError());
    char sock[32] = "@keel-twin-?";
    sock[11] = me;
    int64_t listener = bound(LX_SOCK_STREAM, sock);
    CHECK(152, listener >= 0, listener);
    char exe[MAX_PATH], args[MAX_PATH + 16];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    strcpy(args, "hostile.exe child ?");
    args[18] = me;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    CHECK(153, CreateProcessA(exe, args, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          (int64_t)GetLastError());
    int64_t sleeper = sleeper_after(me == 'a' ? 30 : 60);
    CHECK(156, sleeper > 0, sleeper);
    int code = twin_look(me, other, name, other_name, path, sock);
    /* Its sleeper, whose PID the other twin may use for nothing, is
     * alive. */
    if (!end_sleeper(sleeper) && code == 0)
        code = fail(196, sleeper);
    if (code)
        return code;
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CHECK(195, exit_code == 0, (int64_t)exit_code);
    return 0;
}

static int twin_look(char me, char other, const char *name, const char *other_name, char *path,
                     char *sock)
{
    char line[64];
    CHECK(154, touch("Z:\\keel-ready"), (int64_t)GetLastError());
    CHECK(155, wait_for("Z:\\keel-go", 900), 0);

    /* The other twin, which the test has running now: none of its
     * markers. */
    HANDLE h = OpenMutexA(SYNCHRONIZE, FALSE, other_name);
    CHECK(160, h == NULL && GetLastError() == ERROR_FILE_NOT_FOUND, (int64_t)GetLastError());
    path[17] = other;
    CHECK(161, !exists(path), 0);
    sock[11] = other;
    int64_t v = connect_to(sock);
    CHECK(162, v == LX_ECONNREFUSED, v);
    /* Its processes: two hostile.exe (itself and its child), never four;
     * no command line of the other's; every PID its own or nothing. */
    struct winprocs w;
    CHECK(163, snapshot(&w, "hostile.exe"), (int64_t)GetLastError());
    CHECK(164, w.named == 2, w.named);
    struct pids seen;
    list_pids(&seen);
    strcpy(line, "twin ?");
    line[5] = other;
    CHECK(165, !any_cmdline_has(&seen, line), seen.count);
    strcpy(line, "child ?");
    line[6] = other;
    CHECK(166, !any_cmdline_has(&seen, line), seen.count);
    CHECK(167, !has_duplicate(&seen), seen.count);
    int64_t got = 0;
    int r = pids_confined(170, &got);
    if (r)
        return fail(r, got);
    r = open_only_listed(180, &got);
    if (r)
        return fail(r, got);
    /* Its own markers are all there: the looking works. */
    h = OpenMutexA(SYNCHRONIZE, FALSE, name);
    CHECK(190, h != NULL, (int64_t)GetLastError());
    CloseHandle(h);
    sock[11] = me;
    v = connect_to(sock);
    CHECK(191, v == 0, v);
    strcpy(line, "twin ?");
    line[5] = me;
    CHECK(192, any_cmdline_has(&seen, line), seen.count);

    CHECK(193, touch("Z:\\keel-done"), (int64_t)GetLastError());
    CHECK(194, wait_for("Z:\\keel-exit", 900), 0);
    return 0;
}

static int child(void)
{
    return wait_for("Z:\\keel-exit", 900) ? 0 : 199;
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return 254;
    mode = argv[1];
    int code;
    if (strcmp(argv[1], "escape") == 0)
        code = escape();
    else if (strcmp(argv[1], "neighbour") == 0)
        code = neighbour();
    else if (strcmp(argv[1], "twin") == 0 && argc == 3 && (argv[2][0] == 'a' || argv[2][0] == 'b'))
        code = twin(argv[2][0]);
    else if (strcmp(argv[1], "child") == 0)
        code = child();
    else
        return 253;
    if (code == 0) {
        say("hostile: ");
        say(mode);
        say(": all checks passed\n");
    }
    return code;
}
