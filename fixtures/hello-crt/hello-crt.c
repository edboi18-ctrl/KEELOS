/* Phase 4, P4-T7: a normal C program for Windows, built with MinGW-w64,
 * that uses the C runtime's printf, malloc and file I/O, and a second
 * thread. Wine runs it on Linux and on Keel; each check prints one line
 * and the exit status says which check failed (0: all passed).
 *
 * Windows API used (Microsoft Learn, Win32 API reference):
 * - GetTempPathA: the temporary directory (TMP, then TEMP, then
 *   USERPROFILE), ending in a backslash; its length without the NUL, or
 *   the size needed when the buffer is too small, or 0 on failure.
 * - CreateThread, WaitForSingleObject (INFINITE), GetExitCodeThread,
 *   CloseHandle.
 * C runtime (ISO C11, 7.21 and 7.22): printf, fflush, malloc, free,
 * fopen, fwrite, fread, fclose, remove. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#define BLOCK_SIZE (1024 * 1024)

/* The line the file round trip writes and reads back. */
static const char FILE_TEXT[] = "written by hello-crt and read back\n";

/* Set by the second thread; read by the first after joining it. */
static volatile LONG thread_sum;

/* The second thread: sums 1..100 (5050) and returns 7 as its exit code,
 * so the first thread can check both the shared memory and the code. */
static DWORD WINAPI worker(LPVOID arg)
{
    LONG limit = (LONG)(INT_PTR)arg;
    LONG sum = 0;
    for (LONG i = 1; i <= limit; i++)
        sum += i;
    thread_sum = sum;
    return 7;
}

/* 1 MiB from malloc, filled with a position-dependent pattern and read
 * back, so every page of the block is touched. */
static int check_malloc(void)
{
    unsigned char *block = malloc(BLOCK_SIZE);
    if (block == NULL)
        return 0;
    for (size_t i = 0; i < BLOCK_SIZE; i++)
        block[i] = (unsigned char)(i * 7 + 3);
    for (size_t i = 0; i < BLOCK_SIZE; i++) {
        if (block[i] != (unsigned char)(i * 7 + 3)) {
            free(block);
            return 0;
        }
    }
    free(block);
    return 1;
}

/* Writes FILE_TEXT to a file in the temporary directory with stdio,
 * reads it back, compares and removes the file. */
static int check_file(void)
{
    char path[MAX_PATH + 32];
    DWORD len = GetTempPathA(MAX_PATH, path);
    if (len == 0 || len > MAX_PATH)
        return 0;
    strcat(path, "hello-crt.txt");

    FILE *f = fopen(path, "wb");
    if (f == NULL)
        return 0;
    size_t want = sizeof(FILE_TEXT) - 1;
    if (fwrite(FILE_TEXT, 1, want, f) != want) {
        fclose(f);
        return 0;
    }
    if (fclose(f) != 0)
        return 0;

    char back[sizeof(FILE_TEXT) + 16];
    f = fopen(path, "rb");
    if (f == NULL)
        return 0;
    size_t got = fread(back, 1, sizeof(back), f);
    fclose(f);
    int same = got == want && memcmp(back, FILE_TEXT, want) == 0;
    return remove(path) == 0 && same;
}

/* Runs worker on a second thread and joins it. */
static int check_thread(void)
{
    HANDLE thread = CreateThread(NULL, 0, worker, (LPVOID)(INT_PTR)100, 0, NULL);
    if (thread == NULL)
        return 0;
    if (WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0) {
        CloseHandle(thread);
        return 0;
    }
    DWORD code = 0;
    BOOL ok = GetExitCodeThread(thread, &code);
    CloseHandle(thread);
    return ok && code == 7 && thread_sum == 5050;
}

int main(void)
{
    printf("hello-crt: printf %d %s\n", 42, "ok");
    fflush(stdout);

    if (!check_malloc()) {
        printf("hello-crt: malloc FAILED\n");
        return 2;
    }
    printf("hello-crt: malloc ok\n");
    fflush(stdout);

    if (!check_file()) {
        printf("hello-crt: file FAILED\n");
        return 3;
    }
    printf("hello-crt: file ok\n");
    fflush(stdout);

    if (!check_thread()) {
        printf("hello-crt: thread FAILED\n");
        return 4;
    }
    printf("hello-crt: thread ok\n");
    printf("hello-crt: all passed\n");
    return 0;
}
