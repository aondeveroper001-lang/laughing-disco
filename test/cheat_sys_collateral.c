/*
 * Item 2 discriminator: what a LocalSystem service can still DO to a protected target once the
 * whole-SID-class exemption is gone. The rights probes in cheat_etwti_pair answer "does the open
 * return a handle" (it always does - the pre-op callback clears bits after the open), so this tool
 * performs the operations real monitoring lanes depend on and reports the functional outcome.
 *
 * One handle per operation on purpose: a strip on VM_READ must not hide whether SET_INFORMATION survived.
 *
 * usage: cheat_sys_collateral <target-pid> [pre-delay-ms] [target-tid] [outfile]
 * argv[4] is mandatory when started from a service: a service-started cmd loses the child's stdout.
 */
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "advapi32.lib")

static void Line(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

static void Err(const char *what)
{
    Line("      err=%lu", GetLastError());
}

/* SYSTEM has SeDebugPrivilege in its token but leaves it disabled; every monitoring service enables it. */
static BOOL EnableDebugPrivilege(void)
{
    TOKEN_PRIVILEGES tp;
    LUID luid;
    HANDLE tok = NULL;
    memset(&tp, 0, sizeof(tp));
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    if (!LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &luid)) { CloseHandle(tok); return FALSE; }
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

static void ProbeQuery(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) { Line("[COLL] query_limited_open -> FAILED"); Err("open"); return; }
    char name[512];
    DWORD len = (DWORD)sizeof(name);
    if (QueryFullProcessImageNameA(h, 0, name, &len)) {
        Line("[COLL] query_limited_open -> OK image=%s", name);
    } else {
        Line("[COLL] query_limited_open -> OPENED_BUT_QUERY_FAILED");
        Err("QueryFullProcessImageName");
    }
    CloseHandle(h);
}

static void ProbeTimesAndWorkingSet(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) { Line("[COLL] query_vmread_open -> FAILED"); Err("open"); return; }
    FILETIME c, e, k, u;
    if (GetProcessTimes(h, &c, &e, &k, &u)) {
        Line("[COLL] GetProcessTimes -> OK kernel=%lu user=%lu", (DWORD)k.dwLowDateTime, (DWORD)u.dwLowDateTime);
    } else {
        Line("[COLL] GetProcessTimes -> FAILED");
        Err("GetProcessTimes");
    }
    SIZE_T minW = 0, maxW = 0;
    ULONG wsFlags = 0;
    if (GetProcessWorkingSetSizeEx(h, &minW, &maxW, &wsFlags)) {
        Line("[COLL] GetProcessWorkingSetSize -> OK min=%llu max=%llu flags=0x%lX",
             (unsigned long long)minW, (unsigned long long)maxW, wsFlags);
    } else {
        Line("[COLL] GetProcessWorkingSetSize -> FAILED");
        Err("GetProcessWorkingSetSizeEx");
    }
    CloseHandle(h);
}

/* The WMI / task-manager / EDR module-listing path: TH32CS_SNAPMODULE needs QUERY_INFORMATION|VM_READ. */
static UINT_PTR ProbeModules(DWORD pid, int *outCount)
{
    *outCount = 0;
    HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (sn == INVALID_HANDLE_VALUE) {
        Line("[COLL] Toolhelp32Snapshot -> FAILED");
        Err("CreateToolhelp32Snapshot");
        return 0;
    }
    MODULEENTRY32 me;
    memset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);
    UINT_PTR base = 0;
    int n = 0;
    if (Module32First(sn, &me)) {
        do {
            if (n == 0) { base = (UINT_PTR)me.modBaseAddr; }
            n++;
        } while (n < 64 && Module32Next(sn, &me));
    } else {
        Line("[COLL] Toolhelp32Snapshot -> OPENED_BUT_MODULE32FIRST_FAILED (modules=%d)", n);
        Err("Module32First");
        CloseHandle(sn);
        return 0;
    }
    *outCount = n;
    Line("[COLL] Toolhelp32Snapshot -> OK modules_reported=%d first_base=0x%llX", n, (unsigned long long)base);
    CloseHandle(sn);
    return base;
}

/* psapi is a second, independent route to the same rights - a service may use either. */
static void ProbePsapi(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) { Line("[COLL] psapi_open -> FAILED"); Err("open"); return; }
    HMODULE mods[64];
    DWORD needed = 0;
    if (EnumProcessModulesEx(h, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) {
        Line("[COLL] EnumProcessModulesEx -> OK modules=%lu", (DWORD)(needed / sizeof(HMODULE)));
    } else {
        Line("[COLL] EnumProcessModulesEx -> FAILED");
        Err("EnumProcessModulesEx");
    }
    CloseHandle(h);
}

static void ProbeRead(DWORD pid, UINT_PTR addr)
{
    if (!addr) { Line("[COLL] ReadProcessMemory -> SKIPPED (no module base)"); return; }
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) { Line("[COLL] vmread_open -> FAILED"); Err("open"); return; }
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQueryEx(h, (LPCVOID)addr, &mbi, sizeof(mbi))) {
        Line("[COLL] VirtualQueryEx -> OK state=0x%lX prot=0x%lX", mbi.State, mbi.Protect);
    } else {
        Line("[COLL] VirtualQueryEx -> FAILED");
        Err("VirtualQueryEx");
    }
    unsigned char buf[16];
    SIZE_T rd = 0;
    if (ReadProcessMemory(h, (LPCVOID)addr, buf, 4, &rd) && rd == 4) {
        Line("[COLL] ReadProcessMemory -> OK read=%lu first=0x%02X%02X", (DWORD)rd, buf[0], buf[1]);
    } else {
        Line("[COLL] ReadProcessMemory -> FAILED");
        Err("ReadProcessMemory");
    }
    CloseHandle(h);
}

static void ProbeWrite(DWORD pid, UINT_PTR addr)
{
    HANDLE h = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE, FALSE, pid);
    if (!h) { Line("[COLL] vmwrite_open -> FAILED"); Err("open"); return; }
    /* Write into memory we committed rather than an image page: a read-only section gives err=998 and that
       would read like a rights strip when it is only page protection. */
    SIZE_T wr = 0;
    unsigned char b = 0x90;
    LPVOID m = VirtualAllocEx(h, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m) {
        Line("[COLL] VirtualAllocEx RW -> FAILED (module-base write skipped)");
        Err("VirtualAllocEx");
        CloseHandle(h);
        return;
    }
    if (WriteProcessMemory(h, m, &b, 1, &wr) && wr == 1) {
        Line("[COLL] VirtualAllocEx RW -> OK  WriteProcessMemory -> OK wrote=%lu at 0x%llX",
             (DWORD)wr, (unsigned long long)(UINT_PTR)m);
    } else {
        Line("[COLL] VirtualAllocEx RW -> OK  WriteProcessMemory -> FAILED");
        Err("WriteProcessMemory");
    }
    if (!VirtualFreeEx(h, m, 0, MEM_RELEASE)) { Line("[COLL] VirtualFreeEx -> FAILED"); Err("VirtualFreeEx"); }
    (void)addr;
    CloseHandle(h);
}

static void ProbePriority(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_SET_INFORMATION, FALSE, pid);
    if (!h) { Line("[COLL] setinfo_open -> FAILED"); Err("open"); return; }
    if (SetPriorityClass(h, IDLE_PRIORITY_CLASS)) {
        Line("[COLL] SetPriorityClass(IDLE) -> OK");
        SetPriorityClass(h, NORMAL_PRIORITY_CLASS);
    } else {
        Line("[COLL] SetPriorityClass(IDLE) -> FAILED");
        Err("SetPriorityClass");
    }
    CloseHandle(h);
}

/* WER crash collection attaches; a protected game that cannot be attached to loses its dumps. */
static void ProbeDebug(DWORD pid)
{
    if (DebugActiveProcess(pid)) {
        Line("[COLL] DebugActiveProcess -> OK (attached, stopping)");
        DWORD t0 = GetTickCount();
        DEBUG_EVENT ev;
        while (GetTickCount() - t0 < 3000) {
            if (WaitForDebugEvent(&ev, 500)) {
                Line("[COLL]   debug event code=0x%lX", ev.dwDebugEventCode);
                if (!ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE)) break;
                if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) break;
            } else break;
        }
        if (!DebugActiveProcessStop(pid)) { Line("[COLL] DebugActiveProcessStop -> FAILED"); Err("stop"); }
    } else {
        Line("[COLL] DebugActiveProcess -> FAILED");
        Err("DebugActiveProcess");
    }
}

/* Snapshotting threads needs no handle to the target, so this works even when every open is clipped. */
static DWORD FirstThreadOf(DWORD pid)
{
    HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (sn == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te;
    memset(&te, 0, sizeof(te));
    te.dwSize = sizeof(te);
    DWORD tid = 0;
    if (Thread32First(sn, &te)) {
        do { if (te.th32OwnerProcessID == pid) { tid = te.th32ThreadID; break; } } while (Thread32Next(sn, &te));
    }
    CloseHandle(sn);
    return tid;
}

static void ProbeThread(DWORD tid)
{
    if (!tid) { Line("[COLL] thread_suspend -> SKIPPED (no tid)"); return; }
    HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!h) { Line("[COLL] thread_open -> FAILED"); Err("open"); return; }
    DWORD r = SuspendThread(h);
    if (r == (DWORD)-1) {
        Line("[COLL] SuspendThread -> FAILED");
        Err("SuspendThread");
        CloseHandle(h);
        return;
    }
    Line("[COLL] SuspendThread -> OK prev_count=%lu", r);
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;
    // Only meaningful while suspended; a running thread returns ERROR_ACCESS_DENIED by design.
    if (GetThreadContext(h, &ctx)) {
        Line("[COLL] GetThreadContext -> OK rip=0x%llX", (unsigned long long)ctx.Rip);
    } else {
        Line("[COLL] GetThreadContext -> FAILED");
        Err("GetThreadContext");
    }
    if (ResumeThread(h) == (DWORD)-1) { Line("[COLL] ResumeThread -> FAILED"); Err("ResumeThread"); }
    CloseHandle(h);
}

/* Last: it removes the target, so every other result is already on disk. */
static void ProbeTerminate(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!h) { Line("[COLL] terminate_open -> FAILED"); Err("open"); return; }
    if (TerminateProcess(h, 0)) {
        Line("[COLL] TerminateProcess -> OK (target destroyed)");
    } else {
        Line("[COLL] TerminateProcess -> FAILED");
        Err("TerminateProcess");
    }
    CloseHandle(h);
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: %s <target-pid> [pre-delay-ms] [target-tid] [outfile]\n", argv[0]); return 2; }
    if (argc >= 5) {
        if (!freopen(argv[4], "w", stdout)) { printf("freopen failed err=%lu\n", GetLastError()); return 3; }
        setvbuf(stdout, NULL, _IONBF, 0);
    }
    DWORD pid = (DWORD)strtoul(argv[1], NULL, 10);
    DWORD delay = (argc >= 3) ? (DWORD)strtoul(argv[2], NULL, 10) : 0;
    DWORD tid = (argc >= 4) ? (DWORD)strtoul(argv[3], NULL, 10) : 0;

    Line("[COLL] self=%lu target=%lu tid=%lu delay=%lu", (DWORD)GetCurrentProcessId(), pid, tid, delay);
    Line("[COLL] SeDebugPrivilege enabled=%d", (int)EnableDebugPrivilege());
    if (!tid) { tid = FirstThreadOf(pid); Line("[COLL] auto-selected tid=%lu", tid); }
    if (delay) Sleep(delay);

    UINT_PTR base = 0;
    int mods = 0;
    ProbeQuery(pid);
    ProbeTimesAndWorkingSet(pid);
    base = ProbeModules(pid, &mods);
    ProbePsapi(pid);
    if (!base && mods == 0) {
        /* Without a module base, fall back to the image the loader maps first for every x64 process. */
        base = (UINT_PTR)0x140000000ull;
        Line("[COLL] read target address falls back to 0x%llX", (unsigned long long)base);
    }
    ProbeRead(pid, base);
    ProbeWrite(pid, base);
    ProbePriority(pid);
    ProbeDebug(pid);
    ProbeThread(tid);
    ProbeTerminate(pid);
    Line("[COLL] done");
    return 0;
}
