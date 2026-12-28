/*
 * Thread-pressure tool for the Peregrine Threads lane: many long-lived threads plus
 * continuous churn, so a scan that suspends each thread races a moving thread list
 * (the live protected client behaves the same way).
 *
 * No stdin reads: it runs for <seconds> and exits, so a harness never loses output to a
 * blocked getchar.
 *
 * Usage: cheat_threads.exe [thread_count] [seconds]
 */
#include <stdio.h>
#include <stdlib.h>
#include <windows.h>

static volatile LONG g_stop = 0;

static DWORD WINAPI sleeper(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        Sleep(200);
    }
    return 0;
}

static DWORD WINAPI shortlived(LPVOID arg)
{
    (void)arg;
    Sleep(60);
    return 0;
}

int main(int argc, char **argv)
{
    int count = (argc > 1) ? atoi(argv[1]) : 250;
    int seconds = (argc > 2) ? atoi(argv[2]) : 600;
    if (count < 1) count = 1;
    if (count > 1024) count = 1024;
    if (seconds < 5) seconds = 5;

    printf("cheat_threads PID = %lu, holding %d threads for %ds\n",
           GetCurrentProcessId(), count, seconds);
    fflush(stdout);

    HANDLE *threads = calloc((size_t)count, sizeof(HANDLE));
    if (!threads) return 2;
    for (int i = 0; i < count; i++) {
        threads[i] = CreateThread(NULL, 0, sleeper, NULL, 0, NULL);
    }

    ULONGLONG until = GetTickCount64() + (ULONGLONG)seconds * 1000ULL;
    while (GetTickCount64() < until) {
        for (int i = 0; i < 12; i++) {
            HANDLE h = CreateThread(NULL, 0, shortlived, NULL, 0, NULL);
            if (h) CloseHandle(h);
        }
        Sleep(250);
    }

    InterlockedExchange(&g_stop, 1);
    for (int i = 0; i < count; i++) {
        if (threads[i]) {
            WaitForSingleObject(threads[i], 2000);
            CloseHandle(threads[i]);
        }
    }
    free(threads);
    printf("cheat_threads done\n");
    return 0;
}
