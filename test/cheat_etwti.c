#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <tlhelp32.h>

/*
 * ETW-TI smoketest: exercises every remote operation that the
 * Microsoft-Windows-Threat-Intelligence provider reports.
 *
 * Triggers (all remote, targeting game.exe):
 *   - ALLOCVM_REMOTE      (VirtualAllocEx)
 *   - PROTECTVM_REMOTE    (VirtualProtectEx)
 *   - WRITEVM_REMOTE      (WriteProcessMemory)
 *   - READVM_REMOTE       (ReadProcessMemory)
 *   - SUSPEND_THREAD      (SuspendThread on remote thread)
 *   - RESUME_THREAD       (ResumeThread on remote thread)
 *
 * Triggers (local, in this process):
 *   - ALLOCVM_LOCAL        (VirtualAlloc RWX)
 *   - PROTECTVM_LOCAL      (VirtualProtect to RWX)
 *
 * Usage:
 *   1. Start game.exe, note its PID
 *   2. Add the PID in Peregrine, click ETW-TI
 *   3. cheat_etwti.exe <PID> [--rw]
 *   4. Watch for all event types in the Peregrine GUI
 *
 *   --rw  allocate the remote page PAGE_READWRITE and flip it to RWX in step 4 instead of
 *         creating it executable.
 *
 * Measured 2026-12-28 (gui_etw_rwx_leg.ps1, A/B legs in one trace window against the same
 * unprotected target): Windows emits ALLOCVM_REMOTE only when the remote allocation is *created*
 * executable. The RW-then-VirtualProtectEx shape, with WPM/RPM/suspend/resume all reported OK by
 * this tool, produced zero TI records. Default mode is the shape that emits, --rw is the control
 * that does not.
 *
 * Against a Peregrine-protected target the remote steps can legitimately fail with error 5 — the
 * kernel ObCallback strips VM rights from the handle, which is the handle-access lane reporting,
 * not a defect here.
 */

static DWORD find_thread_in_process(DWORD pid)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    DWORD tid = 0;

    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) {
                tid = te.th32ThreadID;
                break;
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return tid;
}

int main(int argc, char* argv[])
{
    /* The harness reads this file while the run is live. Block-buffered stdout to a redirect
       keeps every per-op result invisible until exit, and exit is after the breakpoints/ops are
       already undone — the run looks blind. Same reason cheat_hwbp.c does this. */
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) {
        printf("Usage: cheat_etwti.exe <target_PID> [--rw]\n");
        printf("\nExercises all ETW-TI event types against the target process.\n");
        printf("--rw allocates PAGE_READWRITE and protects to RWX afterwards (the shape that\n");
        printf("emits nothing on an unprotected target) instead of allocating executable.\n");
        printf("Start ETW-TI in Peregrine first, then run this.\n");
        return 1;
    }

    DWORD pid = (DWORD)atoi(argv[1]);
    int rw_mode = 0;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--rw") == 0) rw_mode = 1;
    }
    printf("[ETW-TI] This process PID = %lu\n", GetCurrentProcessId());
    printf("[ETW-TI] Target PID = %lu\n", pid);
    printf("[ETW-TI] Remote alloc = %s\n\n",
        rw_mode ? "PAGE_READWRITE, RWX in step 4 (--rw)" : "PAGE_EXECUTE_READWRITE at alloc");

    /* --- Remote operations --- */
    HANDLE hProc = OpenProcess(
        PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE |
        PROCESS_QUERY_INFORMATION,
        FALSE, pid);

    if (!hProc) {
        printf("[ETW-TI] OpenProcess failed: %lu\n", GetLastError());
        return 1;
    }
    printf("[ETW-TI] Handle acquired\n\n");

    /* 1. ALLOCVM_REMOTE */
    printf("[ETW-TI] 1/8  VirtualAllocEx (ALLOCVM_REMOTE)...\n");
    DWORD allocProt = rw_mode ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE;
    LPVOID remoteMem = VirtualAllocEx(hProc, NULL, 4096,
        MEM_COMMIT | MEM_RESERVE, allocProt);
    if (!remoteMem) {
        printf("  FAILED: %lu\n", GetLastError());
    } else {
        printf("  OK: 0x%p prot=0x%lx\n", remoteMem, allocProt);
    }
    Sleep(500);

    /* 2. WRITEVM_REMOTE */
    printf("[ETW-TI] 2/8  WriteProcessMemory (WRITEVM_REMOTE)...\n");
    const char marker[] = "PEREGRINE_ETW_TEST";
    SIZE_T written = 0;
    if (remoteMem) {
        if (WriteProcessMemory(hProc, remoteMem, marker, sizeof(marker), &written)) {
            printf("  OK: %zu bytes\n", written);
        } else {
            printf("  FAILED: %lu (written=%zu)\n", GetLastError(), written);
        }
    } else {
        printf("  SKIP (no allocation)\n");
    }
    Sleep(500);

    /* 3. READVM_REMOTE */
    printf("[ETW-TI] 3/8  ReadProcessMemory (READVM_REMOTE)...\n");
    char readBuf[64] = {0};
    SIZE_T bytesRead = 0;
    if (remoteMem) {
        if (ReadProcessMemory(hProc, remoteMem, readBuf, sizeof(marker), &bytesRead)) {
            printf("  OK: %zu bytes, data='%s'\n", bytesRead, readBuf);
        } else {
            printf("  FAILED: %lu (read=%zu)\n", GetLastError(), bytesRead);
        }
    } else {
        printf("  SKIP (no allocation)\n");
    }
    Sleep(500);

    /* 4. PROTECTVM_REMOTE */
    printf("[ETW-TI] 4/8  VirtualProtectEx (PROTECTVM_REMOTE)...\n");
    if (remoteMem) {
        DWORD wantProt = rw_mode ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
        DWORD oldProt = 0;
        if (VirtualProtectEx(hProc, remoteMem, 4096, wantProt, &oldProt)) {
            printf("  OK: 0x%lx -> 0x%lx\n", oldProt, wantProt);
        } else {
            printf("  FAILED: %lu (oldProt readback 0x%lx)\n", GetLastError(), oldProt);
        }
    } else {
        printf("  SKIP (no allocation)\n");
    }
    Sleep(500);

    /* 5. SUSPEND_THREAD */
    printf("[ETW-TI] 5/8  SuspendThread (SUSPEND_THREAD)...\n");
    DWORD tid = find_thread_in_process(pid);
    HANDLE hThread = NULL;
    int suspended = 0;
    if (tid) {
        hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid);
        if (hThread) {
            DWORD sc = SuspendThread(hThread);
            if (sc == (DWORD)-1) {
                printf("  FAILED: %lu (TID %lu)\n", GetLastError(), tid);
            } else {
                suspended = 1;
                printf("  OK: suspended TID %lu (count=%lu)\n", tid, sc);
            }
        } else {
            printf("  OpenThread failed: %lu\n", GetLastError());
        }
    } else {
        printf("  SKIP (no thread found)\n");
    }
    Sleep(500);

    /* 6. RESUME_THREAD */
    printf("[ETW-TI] 6/8  ResumeThread (RESUME_THREAD)...\n");
    if (hThread) {
        if (suspended) {
            DWORD sc = ResumeThread(hThread);
            if (sc == (DWORD)-1) {
                printf("  FAILED: %lu — TID %lu may still be suspended\n", GetLastError(), tid);
            } else {
                printf("  OK: resumed TID %lu (count=%lu)\n", tid, sc);
            }
        } else {
            printf("  SKIP (never suspended, handle closed)\n");
        }
        CloseHandle(hThread);
    } else {
        printf("  SKIP (no thread handle)\n");
    }
    Sleep(500);

    /* Cleanup remote alloc */
    if (remoteMem) {
        VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
    }
    CloseHandle(hProc);

    /* --- Local operations --- */

    /* 7. ALLOCVM_LOCAL (RWX) */
    printf("[ETW-TI] 7/8  VirtualAlloc RWX (ALLOCVM_LOCAL)...\n");
    LPVOID localMem = VirtualAlloc(NULL, 4096,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (localMem) {
        printf("  OK: 0x%p\n", localMem);
    } else {
        printf("  FAILED: %lu\n", GetLastError());
    }
    Sleep(500);

    /* 8. PROTECTVM_LOCAL */
    printf("[ETW-TI] 8/8  VirtualProtect to RWX (PROTECTVM_LOCAL)...\n");
    LPVOID localMem2 = VirtualAlloc(NULL, 4096,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (localMem2) {
        DWORD oldProt = 0;
        if (VirtualProtect(localMem2, 4096, PAGE_EXECUTE_READWRITE, &oldProt)) {
            printf("  OK: 0x%lx -> RWX\n", oldProt);
        } else {
            printf("  FAILED: %lu (oldProt readback 0x%lx)\n", GetLastError(), oldProt);
        }
        VirtualFree(localMem2, 0, MEM_RELEASE);
    } else {
        printf("  FAILED: %lu\n", GetLastError());
    }
    Sleep(500);

    if (localMem) VirtualFree(localMem, 0, MEM_RELEASE);

    printf("\n[ETW-TI] All 8 operations complete.\n");
    printf("[ETW-TI] Check Peregrine for: ALLOCVM_REMOTE, WRITEVM_REMOTE, READVM_REMOTE,\n");
    printf("         PROTECTVM_REMOTE, SUSPEND_THREAD, RESUME_THREAD,\n");
    printf("         ALLOCVM_LOCAL, PROTECTVM_LOCAL\n");
    printf("\nPress Enter to exit.\n");
    /* Only wait when a person is attached. A redirected stdin has no Enter coming, and the
       harness would then have to kill the tool mid-report. */
    {
        DWORD stdin_mode = 0;
        if (GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &stdin_mode)) getchar();
    }
    return 0;
}
