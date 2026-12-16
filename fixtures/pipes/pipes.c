/*
 * pipes.exe: a Windows program that starts a child Windows process and
 * reads its output through a pipe (Phase 4 acceptance: "a test that
 * spawns a child Windows process and reads its output through a pipe").
 *
 * The parent makes two anonymous pipes (CreatePipe): one for the child's
 * standard output and error, one for its standard input. Only the child's
 * ends are inheritable (SetHandleInformation clears the flag on the
 * parent's). It starts itself as the child (CreateProcess with
 * STARTF_USESTDHANDLES and inherited handles), closes its copies of the
 * child's ends, writes "ping" to the child's input and closes it, then
 * reads the child's output until the pipe is broken (the child has
 * ended), and checks the child's exit code.
 *
 * The child writes three lines, echoes its input, and then a block of
 * 100,000 bytes, more than a pipe holds, so it must wait for the parent
 * to read; it exits 7. It writes with WriteFile, not printf: the C
 * runtime's text mode would turn "\n" into "\r\n".
 *
 * The parent prints a line for each check and "pipes: all passed", exit
 * 0; a failed check prints "pipes: ... FAILED" and exits with its number.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define BLOCK 100000

static int write_all(HANDLE h, const char *data, DWORD length)
{
    while (length > 0) {
        DWORD wrote = 0;
        if (!WriteFile(h, data, length, &wrote, NULL) || wrote == 0)
            return 0;
        data += wrote;
        length -= wrote;
    }
    return 1;
}

static int child(void)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    static const char lines[] = "child: hello from the child process\n"
                                "child: second line\n"
                                "child: third line\n";
    if (!write_all(out, lines, sizeof lines - 1))
        return 2;
    /* Its input, to the end: what the parent wrote. */
    char input[64];
    DWORD total = 0;
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(in, input + total, sizeof input - 1 - total, &got, NULL) || got == 0)
            break;
        total += got;
        if (total == sizeof input - 1)
            break;
    }
    input[total] = 0;
    char line[128];
    int n = snprintf(line, sizeof line, "child: stdin said %s", input);
    if (n < 0 || !write_all(out, line, (DWORD)n))
        return 3;
    n = snprintf(line, sizeof line, "child: sending %d bytes\n", BLOCK);
    if (n < 0 || !write_all(out, line, (DWORD)n))
        return 4;
    static char block[BLOCK];
    for (int i = 0; i < BLOCK; i++)
        block[i] = (char)('a' + i % 26);
    if (!write_all(out, block, BLOCK))
        return 5;
    return 7;
}

static int failed(const char *what, int code)
{
    printf("pipes: %s FAILED (error %lu)\n", what, GetLastError());
    return code;
}

static int parent(void)
{
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    HANDLE out_read, out_write, in_read, in_write;
    if (!CreatePipe(&out_read, &out_write, &sa, 0) || !CreatePipe(&in_read, &in_write, &sa, 0))
        return failed("CreatePipe", 10);
    /* The parent's ends stay here. */
    if (!SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(in_write, HANDLE_FLAG_INHERIT, 0))
        return failed("SetHandleInformation", 11);

    char exe[MAX_PATH];
    if (GetModuleFileNameA(NULL, exe, sizeof exe) == 0)
        return failed("GetModuleFileNameA", 12);
    char args[] = "pipes.exe child";
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_read;
    si.hStdOutput = out_write;
    si.hStdError = out_write;
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(exe, args, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi))
        return failed("CreateProcessA", 13);
    printf("pipes: child started\n");
    /* Only the child holds its ends now, so its output ends when it does. */
    CloseHandle(out_write);
    CloseHandle(in_read);
    CloseHandle(pi.hThread);
    if (!write_all(in_write, "ping\n", 5))
        return failed("writing the child's input", 14);
    CloseHandle(in_write);

    /* Everything the child writes, until the pipe is broken. */
    static char got[BLOCK + 4096];
    DWORD total = 0;
    for (;;) {
        DWORD n = 0;
        if (!ReadFile(out_read, got + total, sizeof got - total, &n, NULL)) {
            if (GetLastError() == ERROR_BROKEN_PIPE)
                break;
            return failed("ReadFile", 15);
        }
        if (n == 0)
            break;
        total += n;
        if (total == sizeof got)
            return failed("the child's output is too long:", 16);
    }
    CloseHandle(out_read);

    /* Its text lines, then the block. */
    const char *at = got;
    const char *end = got + total;
    for (int i = 0; i < 5; i++) {
        const char *nl = memchr(at, '\n', (size_t)(end - at));
        if (!nl)
            return failed("a line of the child's output", 17);
        printf("pipes: read: %.*s\n", (int)(nl - at), at);
        at = nl + 1;
    }
    if (end - at != BLOCK)
        return failed("the block's length", 18);
    for (int i = 0; i < BLOCK; i++)
        if (at[i] != (char)('a' + i % 26))
            return failed("the block's bytes", 19);
    printf("pipes: block of %d bytes, all as sent\n", BLOCK);

    if (WaitForSingleObject(pi.hProcess, INFINITE) != WAIT_OBJECT_0)
        return failed("WaitForSingleObject", 20);
    DWORD code = 0;
    if (!GetExitCodeProcess(pi.hProcess, &code))
        return failed("GetExitCodeProcess", 21);
    CloseHandle(pi.hProcess);
    printf("pipes: child exit code %lu\n", code);
    if (code != 7)
        return failed("the child's exit code", 22);
    printf("pipes: all passed\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "child") == 0)
        return child();
    return parent();
}
