#pragma once

#include <windows.h>

/* Shared with the GUI (src-tauri/src/protected_pids.rs). The GUI publishes the
   kernel's protected set here; hooks read it to keep non-game traffic off the
   telemetry pipe entirely.

   Fail-open: no publisher (section missing / magic not set / torn read after
   retries) returns 1, so hooks behave as before the filter and the UI's
   protectedPids check stays the safety net. */
#define PEREGRINE_PROT_PIDS_NAME  L"Local\\PeregrineProtectedPids"
#define PEREGRINE_PROT_PIDS_MAGIC 0x50524731u
#define PEREGRINE_PROT_PIDS_MAX   64
#define PEREGRINE_PROT_PIDS_SIZE  (4 + 4 + 4 + PEREGRINE_PROT_PIDS_MAX * 4)

typedef struct {
    volatile LONG seq;
    DWORD magic;
    DWORD count;
    DWORD pids[PEREGRINE_PROT_PIDS_MAX];
} PeregrineProtectedPids;

static SRWLOCK     g_prot_lock = SRWLOCK_INIT;
static HANDLE      g_prot_map = NULL;
static const PeregrineProtectedPids* g_prot_view = NULL;
static ULONGLONG   g_prot_next_try = 0;

/* 1 = pid is in the protected set, or the set is unavailable (fail open). */
static int ProtectedPidsContains(DWORD pid) {
    if (pid == 0) return 0;

    const PeregrineProtectedPids* v;
    AcquireSRWLockShared(&g_prot_lock);
    v = g_prot_view;
    ReleaseSRWLockShared(&g_prot_lock);

    if (!v) {
        AcquireSRWLockExclusive(&g_prot_lock);
        if (!g_prot_view) {
            ULONGLONG now = GetTickCount64();
            if (now >= g_prot_next_try) {
                g_prot_next_try = now + 1000;
                HANDLE h = OpenFileMappingW(FILE_MAP_READ, FALSE, PEREGRINE_PROT_PIDS_NAME);
                if (h) {
                    const void* p = MapViewOfFile(h, FILE_MAP_READ, 0, 0, PEREGRINE_PROT_PIDS_SIZE);
                    if (p) {
                        g_prot_map = h;
                        g_prot_view = (const PeregrineProtectedPids*)p;
                    } else {
                        CloseHandle(h);
                    }
                }
            }
        }
        v = g_prot_view;
        ReleaseSRWLockExclusive(&g_prot_lock);
    }

    if (!v) return 1;

    for (int tries = 0; tries < 8; tries++) {
        LONG s1 = v->seq;
        if (s1 & 1) {
            SwitchToThread();
            continue;
        }
        MemoryBarrier();
        DWORD magic = v->magic;
        DWORD count = v->count;
        int found = 0;
        if (magic == PEREGRINE_PROT_PIDS_MAGIC) {
            if (count > PEREGRINE_PROT_PIDS_MAX) count = PEREGRINE_PROT_PIDS_MAX;
            for (DWORD i = 0; i < count; i++) {
                if (v->pids[i] == pid) {
                    found = 1;
                    break;
                }
            }
        }
        MemoryBarrier();
        if (v->seq == s1)
            return (magic == PEREGRINE_PROT_PIDS_MAGIC) ? found : 1;
    }
    return 1;
}
