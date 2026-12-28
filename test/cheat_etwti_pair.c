/*
 * Item 8 discriminator: a target that is PPL-stamped *and reachable*.
 *
 * The audit-bit idea is dead on 26200 - RtlTestProtectedAccess masks the protection byte with &7
 * (type) and >>4 (signer) only, so bit 3 never enters the decision. What does make a stamped target
 * reachable is the caller pairing: RtlProtectedAccess entry 3 (Antimalware) = 0x108 grants an
 * Antimalware caller access to an Antimalware target, and the access word next to it (0x000FC7FE)
 * still covers VM_OPERATION|VM_READ|VM_WRITE. So the GUI stamps BOTH this process and the target
 * (cmd 4, type ProtectedLight / signer Antimalware) during the hold window, then this tool opens the
 * target and does the remote operations.
 *
 * Every right is probed on its own because the mask is the actual unknown here: which of
 * TERMINATE / QUERY_INFORMATION / SUSPEND_RESUME / VM_* survive a PPL-to-PPL open. Whatever opens,
 * the tool then performs the operations the TI lane is supposed to name.
 *
 * usage: cheat_etwti_pair <target-pid> [hold-ms] [target-tid]
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { DWORD rights; const char *name; } Probe;

/* Runs after the hold, so the stamp on this process is already in EPROCESS.Protection. */
static void ProbeRights(DWORD pid)
{
    static const Probe probes[] = {
        { PROCESS_TERMINATE,                                  "TERMINATE"                    },
        { PROCESS_QUERY_LIMITED_INFORMATION,                   "QUERY_LIMITED"                },
        { PROCESS_QUERY_INFORMATION,                           "QUERY_INFORMATION"            },
        { PROCESS_SUSPEND_RESUME,                              "SUSPEND_RESUME"               },
        { PROCESS_CREATE_THREAD,                               "CREATE_THREAD"                },
        { PROCESS_VM_OPERATION,                                "VM_OPERATION"                 },
        { PROCESS_VM_READ,                                     "VM_READ"                      },
        { PROCESS_VM_WRITE,                                    "VM_WRITE"                     },
        { PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE, "VM_OPERATION|VM_READ|VM_WRITE" },
        { PROCESS_ALL_ACCESS,                                  "ALL_ACCESS"                   },
    };
    for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
        HANDLE h = OpenProcess(probes[i].rights, FALSE, pid);
        if (h) {
            printf("[PAIR] open %-28s -> OK\n", probes[i].name);
            CloseHandle(h);
        } else {
            printf("[PAIR] open %-28s -> err=%lu\n", probes[i].name, GetLastError());
        }
    }
    fflush(stdout);
}

/* The operations the TI lane should emit: alloc RWX, write, read, then a thread context round trip. */
static void RemoteOps(HANDLE proc, DWORD pid, DWORD tid)
{
    DWORD old = 0;
    LPVOID m = VirtualAllocEx(proc, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    printf("[PAIR] VirtualAllocEx RWX -> %s\n", m ? "OK" : "FAILED");
    if (!m) { printf("      err=%lu\n", GetLastError()); fflush(stdout); return; }
    Sleep(300);

    unsigned char sc[] = { 0xB8, 0x65, 0x00, 0x00, 0x00, 0xC3 };
    SIZE_T w = 0;
    BOOL ok = WriteProcessMemory(proc, m, sc, sizeof(sc), &w);
    printf("[PAIR] WriteProcessMemory -> %s (%lu bytes)\n", ok ? "OK" : "FAILED", ok ? (DWORD)w : 0);
    if (!ok) printf("      err=%lu\n", GetLastError());
    fflush(stdout);
    Sleep(300);

    unsigned char rb[8] = { 0 };
    SIZE_T r = 0;
    ok = ReadProcessMemory(proc, m, rb, sizeof(rb), &r);
    printf("[PAIR] ReadProcessMemory -> %s (%lu bytes)\n", ok ? "OK" : "FAILED", ok ? (DWORD)r : 0);
    if (!ok) printf("      err=%lu\n", GetLastError());
    fflush(stdout);

    if (VirtualProtectEx(proc, m, 4096, PAGE_EXECUTE_READ, &old))
        printf("[PAIR] VirtualProtectEx RWX->RX -> OK (old=0x%lX)\n", old);
    else
        printf("[PAIR] VirtualProtectEx -> err=%lu\n", GetLastError());
    fflush(stdout);

    if (!tid) { printf("[PAIR] no tid given, skipping the thread leg\n"); return; }

    HANDLE ht = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
    if (!ht) {
        printf("[PAIR] OpenThread %lu -> err=%lu\n", tid, GetLastError());
        fflush(stdout);
        return;
    }
    DWORD prev = SuspendThread(ht);
    printf("[PAIR] SuspendThread -> %lu (0xFFFFFFFF == failed)\n", prev);
    if (prev != (DWORD)-1) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(ht, &ctx)) {
            printf("[PAIR] GetThreadContext -> rip=0x%llx\n", (unsigned long long)ctx.Rip);
            /* Same context written back: SETCTX_REMOTE is the record wanted, not a hijack. */
            if (SetThreadContext(ht, &ctx)) printf("[PAIR] SetThreadContext -> OK\n");
            else printf("[PAIR] SetThreadContext -> err=%lu\n", GetLastError());
        } else {
            printf("[PAIR] GetThreadContext -> err=%lu\n", GetLastError());
        }
    }
    ResumeThread(ht);
    CloseHandle(ht);
    fflush(stdout);
    (void)pid;
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: cheat_etwti_pair <target-pid> [hold-ms] [target-tid] [out-file]\n"); return 1; }
    DWORD pid = (DWORD)strtoul(argv[1], NULL, 10);
    DWORD hold = (argc > 2) ? (DWORD)strtoul(argv[2], NULL, 10) : 12000;
    DWORD tid = (argc > 3) ? (DWORD)strtoul(argv[3], NULL, 10) : 0;

    /* argv[4] is for the service leg: a process the SCM starts has no console, and cmd's redirection
     * inside a service bat drops the child's output (proved at 10:09 - the file kept only the echo
     * line). The tool opening its own file works from any station. */
    if (argc > 4 && argv[4][0]) {
        if (!freopen(argv[4], "w", stdout)) {
            printf("[PAIR] freopen FAILED for %s err=%lu\n", argv[4], GetLastError());
        }
        setvbuf(stdout, NULL, _IONBF, 0);
    }

    /* The hold is the window the driver-side stamp needs: the script clicks PPL for this pid and
     * for the target while we are still asleep. */
    printf("[PAIR] self=%lu target=%lu tid=%lu hold=%lu\n", GetCurrentProcessId(), pid, tid, hold);
    fflush(stdout);
    Sleep(hold);
    printf("[PAIR] awake\n");
    fflush(stdout);

    ProbeRights(pid);

    HANDLE h = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, pid);
    if (!h) {
        printf("[PAIR] NO VM HANDLE err=%lu - remote ops skipped\n", GetLastError());
        fflush(stdout);
        printf("[PAIR] done\n");
        return 2;
    }
    RemoteOps(h, pid, tid);
    CloseHandle(h);

    printf("[PAIR] done\n");
    fflush(stdout);
    return 0;
}
