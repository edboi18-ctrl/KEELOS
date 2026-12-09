/* Phase 4, P4-T9: Windows exception handling, end to end. A hardware
 * fault in the program becomes a CPU exception, which Keel delivers to
 * Wine as a signal; Wine turns the signal and its saved context into a
 * Windows exception record and runs the program's handlers. Each check
 * prints one line; the exit status says which failed (0: all passed).
 *
 * Microsoft Learn (C/C++ language reference and Win32 API):
 * - try-except statement: `__try { } __except (filter) { }`, the filter
 *   returning EXCEPTION_EXECUTE_HANDLER (1) to run the handler;
 *   GetExceptionCode in the filter or handler; GetExceptionInformation in
 *   the filter only.
 * - try-finally statement: the `__finally` block runs when control leaves
 *   the `__try` block, including by an exception unwinding past it.
 * - EXCEPTION_RECORD: for EXCEPTION_ACCESS_VIOLATION,
 *   ExceptionInformation[0] is 0 for a read, 1 for a write (8 for an
 *   instruction fetch), and ExceptionInformation[1] the address.
 * - You can't mix SEH and C++ try/catch in one function, so each check is
 *   its own function.
 * Clang (MSVCCompatibility.html): SEH "mostly works" on x64, but an
 * asynchronous exception raised in the same frame as its `__try` cannot be
 * caught; every fault is therefore in a separate, non-inlined function.
 * C++ exceptions: ISO C++ throw/catch, with a local object's destructor
 * run during unwinding. */
#include <cstdio>
#include <stdexcept>
#include <string_view>
#include <windows.h>

/* What a filter saw, kept for the handler. */
struct Seen {
    DWORD code;
    ULONG_PTR kind;
    ULONG_PTR address;
};

/* Records the exception and asks for the handler to run. */
static int record(EXCEPTION_POINTERS *info, Seen *seen)
{
    const EXCEPTION_RECORD *r = info->ExceptionRecord;
    seen->code = r->ExceptionCode;
    if (r->NumberParameters >= 2) {
        seen->kind = r->ExceptionInformation[0];
        seen->address = r->ExceptionInformation[1];
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

__attribute__((noinline)) static void store(volatile int *p)
{
    *p = 1;
}

__attribute__((noinline)) static int load(volatile int *p)
{
    return *p;
}

/* The quotient goes to a volatile object, so the division must happen:
 * an unused quotient is no side effect, and the compiler removed the whole
 * call when the result was discarded. The divisor is read from a volatile
 * object, so the compiler cannot know it is zero. */
static volatile int quotient;
static volatile int zero;

__attribute__((noinline)) static void divide(int a)
{
    quotient = a / zero;
}

/* A store to address 0x10 (unmapped): an access violation, write. */
static bool check_write()
{
    Seen seen = {0, 99, 0};
    bool caught = false;
    __try {
        store(reinterpret_cast<volatile int *>(0x10));
    } __except (record(GetExceptionInformation(), &seen)) {
        caught = true;
    }
    std::printf("seh: write fault caught %d code %#lx kind %lu address %#lx\n", caught,
                static_cast<unsigned long>(seen.code), static_cast<unsigned long>(seen.kind),
                static_cast<unsigned long>(seen.address));
    return caught && seen.code == EXCEPTION_ACCESS_VIOLATION && seen.kind == 1 &&
           seen.address == 0x10;
}

/* A load from address 0x20 (unmapped): an access violation, read. */
static bool check_read()
{
    Seen seen = {0, 99, 0};
    bool caught = false;
    __try {
        load(reinterpret_cast<volatile int *>(0x20));
    } __except (record(GetExceptionInformation(), &seen)) {
        caught = true;
    }
    std::printf("seh: read fault caught %d code %#lx kind %lu address %#lx\n", caught,
                static_cast<unsigned long>(seen.code), static_cast<unsigned long>(seen.kind),
                static_cast<unsigned long>(seen.address));
    return caught && seen.code == EXCEPTION_ACCESS_VIOLATION && seen.kind == 0 &&
           seen.address == 0x20;
}

static volatile int finally_ran;

/* Faults inside a __try whose __finally must run as the exception
 * unwinds past it to the caller's handler. */
__attribute__((noinline)) static void fault_with_finally()
{
    __try {
        store(reinterpret_cast<volatile int *>(0x30));
    } __finally {
        finally_ran = 1;
    }
}

static bool check_finally()
{
    bool caught = false;
    __try {
        fault_with_finally();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        caught = true;
    }
    std::printf("seh: finally ran %d, caught %d\n", finally_ran, caught);
    return caught && finally_ran == 1;
}

/* An integer division by zero: #DE, a different signal (SIGFPE) from a
 * page fault (SIGSEGV). */
static bool check_divide()
{
    DWORD code = 0;
    bool caught = false;
    __try {
        divide(7);
    } __except (code = GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER) {
        caught = true;
    }
    std::printf("seh: divide by zero caught %d code %#lx\n", caught,
                static_cast<unsigned long>(code));
    return caught && code == EXCEPTION_INT_DIVIDE_BY_ZERO;
}

static int destroyed;

/* Counts its destruction, to show unwinding ran it. */
struct Guard {
    ~Guard() { destroyed++; }
};

__attribute__((noinline)) static void thrower()
{
    Guard guard;
    throw std::runtime_error("thrown");
}

/* A C++ exception thrown in a callee, caught by the caller. */
static bool check_cxx()
{
    bool caught = false;
    try {
        thrower();
    } catch (const std::runtime_error &e) {
        caught = std::string_view(e.what()) == "thrown";
    }
    std::printf("cxx: caught %d, destructor ran %d\n", caught, destroyed);
    return caught && destroyed == 1;
}

int main()
{
    if (!check_write())
        return 2;
    if (!check_read())
        return 3;
    if (!check_finally())
        return 4;
    if (!check_divide())
        return 5;
    if (!check_cxx())
        return 6;
    std::printf("seh: all passed\n");
    return 0;
}
